package com.migration.scan.cli;

import com.migration.scan.antwiring.AntBuildWiringGenerator;
import com.migration.scan.encoding.EncodingDetector;
import com.migration.scan.fingerprint.SourceFingerprint;
import com.migration.scan.manifest.ScanManifest;
import com.migration.scan.manifest.ScanManifestIO;
import com.migration.scan.pass1.BuildToolDetector;
import com.migration.scan.pass10.ComplexityTierClassifier;
import com.migration.scan.pass13.AnalysisJsonReader;
import com.migration.scan.pass13.PciDbDetector;
import com.migration.scan.pass2.BuildDependencyScanner;
import com.migration.scan.pass3.JarInventoryScanner;
import com.migration.scan.pass4.DaoClassDiscovery;
import com.migration.scan.pass6to7.ExternalSqlResolver;
import com.migration.scan.pass12.DynamicSqlAnalyzer;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.stream.Collectors;

/**
 * Entry point for the deterministic scan, invoked in place of the 15-pass
 * LLM-executed scan.
 *
 * Usage:
 *   java -jar legacy-scan-tool.jar <projectRoot> <manifestOutputPath>
 *
 * Exit behavior:
 *   - Prints "MANIFEST_CURRENT" and exits 0 if the fingerprint gate matches
 *     (zero passes run - this is the token-saving path).
 *   - Prints "SCAN_COMPLETE" and exits 0 after a full scan + manifest write.
 *   - Prints "BLOCKER: <reason>" and exits 1 for conditions that require a
 *     human (missing analysis.json, unrecognized PCI datasource, etc.) -
 *     surface it, do not work around it.
 *
 * FIX (post-review, "identify all database patterns, nothing left out"):
 * previously this only ever looked at .java files under src/ and jars under
 * WEB-INF/lib. Everything else a project can express DB access or DB
 * dependencies through - .properties/.yaml/.yml config, .xml (SqlMap/hbm.xml/
 * Spring bean config), standalone .sql/.bat/.txt files, and build files
 * (pom.xml/build.gradle/build.xml/ivy.xml) - was invisible. This now does a
 * single directory walk (excluding VCS/build-output/IDE noise dirs) and
 * dispatches each file by extension/name to the pass that owns it, instead
 * of walking the tree once per file type.
 *
 * FIX (post-review, round 2 - "tackle all pending items"):
 *   - PciDbDetector and EncodingDetector existed as classes but were never
 *     actually invoked from here; both are now wired in (see Pass 13 and
 *     the encoding-mix block below).
 *   - AntBuildWiringGenerator.buildXmlFragment() (the actual build.xml
 *     <target> fragment) was fixed for the jar-resource bug earlier but
 *     never called; it now writes migration-targets.xml alongside
 *     download-test-deps.sh.
 *   - manifestDao.methods[]/extendsChain were computed by DaoClassDiscovery
 *     but silently dropped on the floor here instead of being written into
 *     the manifest - now populated, including Pass 15 branch info.
 */
public final class ScanCli {

    private static final Set<String> EXCLUDED_DIRS = Set.of(
            ".git", "target", "build", "out", "node_modules", ".idea", ".vscode", "dist");

    private static final Set<String> BUILD_DEPENDENCY_FILES = Set.of(
            "pom.xml", "build.gradle", "build.gradle.kts", "build.xml", "ivy.xml");

    public static void main(String[] args) throws IOException {
        if (args.length < 2) {
            System.err.println("Usage: ScanCli <projectRoot> <manifestOutputPath>");
            System.exit(2);
        }
        Path projectRoot = Path.of(args[0]);
        Path manifestPath = Path.of(args[1]);

        // ---- Prerequisite check (Gate 1 requirement) ----
        Path analysisJson = projectRoot.resolve(".github/migration/analysis.json");
        if (!analysisJson.toFile().exists()) {
            System.out.println("BLOCKER: analysis.json missing at " + analysisJson
                    + " - dual-connection seeding cannot be routed without it.");
            System.exit(1);
        }

        // ---- Pass 0: fingerprint gate (the missing link, now wired in) ----
        List<Path> sourceRoots = List.of(
                projectRoot.resolve("src"),
                projectRoot.resolve("WEB-INF"));
        sourceRoots = sourceRoots.stream().filter(p -> p.toFile().isDirectory()).toList();

        String storedFingerprint = null;
        if (ScanManifestIO.exists(manifestPath)) {
            storedFingerprint = ScanManifestIO.read(manifestPath).sourceFingerprint;
        }
        // FIX (post-review): SourceFingerprint now requires projectRoot so it
        // can relativize paths - see SourceFingerprint.java for why the
        // previous absolute-path + mtime approach never matched on a fresh
        // checkout.
        var gate = SourceFingerprint.check(projectRoot, sourceRoots, storedFingerprint);
        if (gate.manifestIsCurrent()) {
            System.out.println("MANIFEST_CURRENT - reusing " + manifestPath
                    + " (fingerprint match, zero passes run, zero LLM tokens spent)");
            return;
        }

        System.out.println("Fingerprint mismatch or no prior manifest - running full scan.");

        // ---- Pass 1 ----
        var buildToolResult = new BuildToolDetector().detect(projectRoot);

        // ---- Pass 3 (only meaningful when there's no Maven pom) ----
        var jarFindings = new JarInventoryScanner().scan(projectRoot.resolve("WEB-INF/lib"));

        // ---- Pass 4 (also runs Pass 5 SQL extraction, Pass 11 hierarchy
        // walk, and Pass 15 branch decomposition per class internally -
        // DaoCandidate carries sqlFindings/extendsChain/per-method branches
        // now, so there is no second parse of each file here anymore) ----
        Path srcRoot = projectRoot.resolve("src");
        var discoveryResult = srcRoot.toFile().isDirectory()
                ? new DaoClassDiscovery().discover(srcRoot)
                : new DaoClassDiscovery.DiscoveryResult(List.of(), 0, List.of());
        var daoCandidates = discoveryResult.daoCandidates();

        int oraclePatternCount = 0;
        List<ScanManifest.DaoClass> manifestDaoClasses = new ArrayList<>();
        for (var dao : daoCandidates) {
            var manifestDao = new ScanManifest.DaoClass();
            manifestDao.className = dao.className();
            manifestDao.file = projectRoot.relativize(dao.file()).toString();
            manifestDao.pattern = dao.pattern().name();
            manifestDao.methodCount = dao.methods().size();
            manifestDao.extendsChain = dao.extendsChain();

            int maxBranchCount = 0;
            for (var m : dao.methods()) {
                var manifestMethod = new ScanManifest.Method();
                manifestMethod.name = m.name();
                manifestMethod.paramTypes = m.paramTypes();
                manifestMethod.returnType = m.returnType();
                manifestMethod.branchCoverage = "available";
                for (var b : m.branches()) {
                    var manifestBranch = new ScanManifest.Branch();
                    manifestBranch.type = b.type();
                    manifestBranch.description = b.description();
                    manifestBranch.oracleSpecific = b.oracleSpecific();
                    manifestMethod.branches.add(manifestBranch);
                }
                manifestMethod.branchCount = manifestMethod.branches.size();
                maxBranchCount = Math.max(maxBranchCount, manifestMethod.branchCount);
                manifestDao.methods.add(manifestMethod);
            }
            manifestDao.maxBranchCount = maxBranchCount;

            for (var f : dao.sqlFindings()) {
                oraclePatternCount += f.oraclePatternsFound().size();
                manifestDao.oraclePatterns.addAll(f.oraclePatternsFound());
            }
            manifestDaoClasses.add(manifestDao);
        }

        // ---- Pass 12: dynamic SQL/JPQL/HQL construction (StringBuilder
        // concatenation, String.format/formatted/join, MessageFormat, JPA
        // Criteria/Specification building) - the case SqlExtractor above
        // cannot see, since it only scans whole string literals. Reuses the
        // same javaFiles list DaoClassDiscovery already walked, so this is a
        // second parse pass over the tree rather than a second directory
        // walk. Values traced to a ResourceBundle/Properties lookup are
        // deliberately NOT resolved (see DynamicSqlAnalyzer) - they come back
        // as unresolvedDynamicSql[] for manual follow-up, same "flag, never
        // guess" policy as unknownDbAccess[].
        var dynamicSqlAnalyzer = new DynamicSqlAnalyzer();
        List<ScanManifest.DynamicSqlFinding> dynamicSqlFindings = new ArrayList<>();
        List<ScanManifest.UnresolvedDynamicSql> unresolvedDynamicSql = new ArrayList<>();
        for (Path javaFile : discoveryResult.javaFiles()) {
            try {
                var result = dynamicSqlAnalyzer.analyzeFile(javaFile);
                for (var f : result.findings()) {
                    dynamicSqlFindings.add(toManifestDynamicSqlFinding(projectRoot, javaFile, f));
                }
                for (var u : result.unresolved()) {
                    unresolvedDynamicSql.add(toManifestUnresolvedDynamicSql(projectRoot, javaFile, u));
                }
            } catch (Exception e) {
                System.err.println("WARN: could not analyze dynamic SQL in " + javaFile + ": " + e.getMessage());
            }
        }

        // ---- Pass 2 + Pass 6: everything that isn't Java source - build
        // dependency declarations, and SQL/datasource config in properties/
        // yaml/xml/sql/bat/txt files. One walk, dispatched by file identity,
        // instead of a separate tree walk per file type. ----
        var dependencyScanner = new BuildDependencyScanner();
        var externalResolver = new ExternalSqlResolver();
        List<ScanManifest.DependencyFinding> dependencyFindings = new ArrayList<>();
        List<ScanManifest.ExternalFinding> externalFindings = new ArrayList<>();

        try (var stream = Files.walk(projectRoot)) {
            List<Path> otherFiles = stream
                    .filter(Files::isRegularFile)
                    .filter(p -> !isUnderExcludedDir(projectRoot, p))
                    .sorted()
                    .collect(Collectors.toList());

            for (Path file : otherFiles) {
                String name = file.getFileName().toString();
                try {
                    if (BUILD_DEPENDENCY_FILES.contains(name)) {
                        for (var d : dependencyScanner.scan(file)) {
                            dependencyFindings.add(toManifestDependencyFinding(projectRoot, file, d));
                        }
                    }
                    if (name.endsWith(".xml")) {
                        for (var f : externalResolver.scanXmlFile(file)) {
                            externalFindings.add(toManifestExternalFinding(projectRoot, file, f));
                        }
                    } else if (name.endsWith(".properties") || name.endsWith(".yaml") || name.endsWith(".yml")
                            || name.endsWith(".sql") || name.endsWith(".bat") || name.endsWith(".txt")) {
                        for (var f : externalResolver.scanLineOrientedFile(file)) {
                            externalFindings.add(toManifestExternalFinding(projectRoot, file, f));
                        }
                    }
                } catch (IOException e) {
                    System.err.println("WARN: could not scan " + file + ": " + e.getMessage());
                }
            }
        }
        for (var f : externalFindings) {
            oraclePatternCount += f.oraclePatterns.size();
        }

        // ---- Pass 13: PCI DB classification. Per this class's own
        // documented Gate-1 contract above ("BLOCKER ... unrecognized PCI
        // datasource"), a second Oracle datasource identifier that matches
        // nothing in analysis.json's pci_db_identifiers is a hard BLOCKER,
        // exactly like a missing analysis.json is - never guessed, never
        // silently excluded. The first unmatched identifier is treated as
        // the expected/primary app datasource; identifiers are compared
        // trimmed+lowercased so trivial formatting differences between two
        // files declaring the SAME datasource don't falsely look like a
        // second one. ----
        PciDbDetector.AnalysisPciIdentifiers pciIds;
        try {
            pciIds = AnalysisJsonReader.readPciDbIdentifiers(analysisJson);
        } catch (IOException e) {
            System.out.println("BLOCKER: analysis.json at " + analysisJson + " could not be parsed: " + e.getMessage());
            System.exit(1);
            return;
        }
        var pciDetector = new PciDbDetector();
        List<ScanManifest.PciDbExcluded> pciExcluded = new ArrayList<>();
        Map<String, String> unmatchedOracleDatasources = new LinkedHashMap<>();
        boolean pciDetected = false;
        String pciMatchedIdentifier = null;

        for (var f : externalFindings) {
            if (!f.isOracleJdbcUrl && !f.isOracleDriverClass) continue;
            var result = pciDetector.classify(f.snippet, pciIds);
            if (result.scope() == PciDbDetector.Scope.PCI_DB_EXCLUDED) {
                var pe = new ScanManifest.PciDbExcluded();
                pe.file = f.file;
                pe.pciConnection = result.matchedIdentifier();
                pe.note = "Excluded via analysis.json pci_db_identifiers match on: " + f.snippet;
                pciExcluded.add(pe);
                pciDetected = true;
                pciMatchedIdentifier = result.matchedIdentifier();
            } else {
                unmatchedOracleDatasources.putIfAbsent(f.snippet.trim().toLowerCase(), f.snippet);
            }
        }
        if (unmatchedOracleDatasources.size() > 1) {
            String secondDatasource = unmatchedOracleDatasources.values().stream().skip(1).findFirst().orElseThrow();
            System.out.println("BLOCKER: " + pciDetector.warningFor(secondDatasource));
            System.exit(1);
            return;
        }

        // ---- Encoding pass (Step E1):
        // flags Java source files whose detected encoding isn't UTF-8, so
        // both the complexity tier and a human reviewer know this project
        // needs encoding-aware handling. Steps E3/E4 (writing generated
        // files in a matching encoding) remain the GENERATE step's job, as
        // documented on EncodingDetector - this pass only detects. ----
        var encodingDetector = new EncodingDetector();
        int encodingMixedFileCount = 0;
        for (Path javaFile : discoveryResult.javaFiles()) {
            try {
                var detection = encodingDetector.detect(javaFile);
                if (!"UTF-8".equalsIgnoreCase(detection.encoding())) {
                    encodingMixedFileCount++;
                }
            } catch (IOException e) {
                System.err.println("WARN: could not detect encoding for " + javaFile + ": " + e.getMessage());
            }
        }

        // ---- Pass 10 ----
        var tierClassifier = new ComplexityTierClassifier();
        int maxMethods = daoCandidates.stream().mapToInt(d -> d.methods().size()).max().orElse(0);
        long externalHighRiskDatasourceCount = externalFindings.stream()
                .filter(f -> f.isOracleJdbcUrl || f.isOracleDriverClass)
                .count();
        var tierResult = tierClassifier.classify(new ComplexityTierClassifier.Inputs(
                daoCandidates.size(), maxMethods,
                0 /* crossSchemaDaoCount - Pass 9/schema-map extension point */,
                0 /* proprietaryDatamanagerBeanCount - Pass 8 extension point (deliberately not implemented, see README) */,
                0 /* asfPageBeanCount - Pass 9 extension point (deliberately not implemented, see README) */,
                oraclePatternCount,
                encodingMixedFileCount,
                0 /* connectByCount - covered by oraclePatterns CONNECT BY tag; wire in if isolating separately */,
                0 /* plsqlPackageCallCount - covered by oraclePatterns PLSQL_PACKAGE_CALL tag */,
                (int) externalHighRiskDatasourceCount,
                dynamicSqlFindings.size() + unresolvedDynamicSql.size() /* Pass 12 */
        ));

        // ---- Ant wiring (only if build tool == ANT) ----
        if (buildToolResult.tool() == BuildToolDetector.BuildTool.ANT) {
            var antGen = new AntBuildWiringGenerator();
            var depCheck = antGen.checkDependencies(projectRoot.resolve("WEB-INF/lib"));
            if (!depCheck.missing().isEmpty()) {
                antGen.writeDownloadScript(projectRoot.resolve("download-test-deps.sh"), depCheck.missing());
                System.out.println("Generated download-test-deps.sh for: " + depCheck.missing());
            }
            Path fragmentOut = projectRoot.resolve("migration-targets.xml");
            Files.writeString(fragmentOut, antGen.buildXmlFragment());
            System.out.println("Generated " + fragmentOut + " - merge its <target> blocks into build.xml manually (see file header).");
        }

        // ---- Assemble and write manifest ----
        ScanManifest manifest = new ScanManifest();
        manifest.generated = Instant.now().toString();
        manifest.sourceFingerprint = gate.freshFingerprint();
        manifest.repoHash = gate.freshFingerprint();
        manifest.scannedFileCount = discoveryResult.totalJavaFilesScanned();
        manifest.daoClasses = manifestDaoClasses;
        manifest.dynamicSqlFindings = dynamicSqlFindings;
        manifest.unresolvedDynamicSql = unresolvedDynamicSql;
        manifest.externalSqlFindings = externalFindings;
        manifest.dependencyFindings = dependencyFindings;
        manifest.pciDbExcluded = pciExcluded;
        manifest.pciDbDetected = pciDetected;
        manifest.pciDbIdentifierMatched = pciMatchedIdentifier;
        manifest.complexityTier = tierResult.tier();
        manifest.tierDrivers = tierResult.drivers();
        manifest.recommendedModuleLoad = tierClassifier.recommendedModuleLoad(tierResult.tier());

        ScanManifestIO.write(manifest, manifestPath);

        System.out.println("SCAN_COMPLETE");
        System.out.println("  Build tool: " + buildToolResult.tool());
        System.out.println("  DAO classes found: " + daoCandidates.size());
        System.out.println("  Dynamic SQL construction sites (Pass 12): " + dynamicSqlFindings.size()
                + " resolved, " + unresolvedDynamicSql.size() + " needing MANUAL_REVIEW (externally-sourced value)");
        System.out.println("  External SQL/datasource findings (properties/yaml/xml/sql/bat/txt): " + externalFindings.size());
        System.out.println("  Dependency findings (pom/gradle/ant/ivy): " + dependencyFindings.size());
        System.out.println("  PCI DB excluded: " + pciExcluded.size());
        System.out.println("  Java source files with non-UTF-8 encoding: " + encodingMixedFileCount);
        System.out.println("  Complexity tier: " + tierResult.tier() + " (drivers: " + tierResult.drivers() + ")");
        System.out.println("  Manifest written to: " + manifestPath);
        System.out.println("  Unclassified jars needing review: "
                + jarFindings.stream().filter(j -> j.classification().equals("UNCLASSIFIED")).count());
    }

    private static boolean isUnderExcludedDir(Path projectRoot, Path file) {
        for (Path part : projectRoot.relativize(file)) {
            if (EXCLUDED_DIRS.contains(part.toString())) return true;
        }
        return false;
    }

    private static ScanManifest.DynamicSqlFinding toManifestDynamicSqlFinding(
            Path projectRoot, Path file, DynamicSqlAnalyzer.Finding f) {
        var m = new ScanManifest.DynamicSqlFinding();
        m.file = projectRoot.relativize(file).toString();
        m.className = f.className();
        m.methodName = f.methodName();
        m.line = f.line();
        m.variable = f.variable();
        m.patternType = f.patternType();
        m.confidence = f.confidence().name();
        m.snippet = f.snippet();
        return m;
    }

    private static ScanManifest.UnresolvedDynamicSql toManifestUnresolvedDynamicSql(
            Path projectRoot, Path file, DynamicSqlAnalyzer.UnresolvedFinding u) {
        var m = new ScanManifest.UnresolvedDynamicSql();
        m.file = projectRoot.relativize(file).toString();
        m.className = u.className();
        m.methodName = u.methodName();
        m.line = u.line();
        m.variable = u.variable();
        m.source = u.source();
        m.snippet = u.snippet();
        return m;
    }

    private static ScanManifest.ExternalFinding toManifestExternalFinding(
            Path projectRoot, Path file, ExternalSqlResolver.ExternalFinding f) {
        var m = new ScanManifest.ExternalFinding();
        m.file = projectRoot.relativize(file).toString();
        m.location = f.location();
        m.snippet = f.snippet();
        m.oraclePatterns = f.oraclePatternsFound();
        m.isOracleJdbcUrl = f.isOracleJdbcUrl();
        m.isOracleDriverClass = f.isOracleDriverClass();
        m.riskLevel = f.riskLevel();
        return m;
    }

    private static ScanManifest.DependencyFinding toManifestDependencyFinding(
            Path projectRoot, Path file, BuildDependencyScanner.DependencyFinding d) {
        var m = new ScanManifest.DependencyFinding();
        m.buildFile = projectRoot.relativize(file).toString();
        m.location = d.location();
        m.matchedText = d.matchedText();
        m.classification = d.classification();
        return m;
    }
}
