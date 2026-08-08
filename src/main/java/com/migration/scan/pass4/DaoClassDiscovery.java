package com.migration.scan.pass4;

import com.github.javaparser.StaticJavaParser;
import com.github.javaparser.ast.CompilationUnit;
import com.github.javaparser.ast.body.ClassOrInterfaceDeclaration;
import com.github.javaparser.ast.type.ClassOrInterfaceType;
import com.migration.scan.parsing.JavaParserSupport;
import com.migration.scan.pass11.HierarchyWalker;
import com.migration.scan.pass15.BranchDecomposer;
import com.migration.scan.pass5to7.SqlExtractor;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.*;
import java.util.stream.Collectors;
import java.util.stream.Stream;

/**
 * Pass 4: DAO Class Discovery.
 *
 * This is a textbook AST-visitor problem: JavaParser gives us the class
 * hierarchy, field types, and method call chains directly and
 * deterministically, with no risk of skimming a file or mis-remembering an
 * import list.
 *
 * FIXES (post-review):
 *   1. parseFile() previously `return`ed on the FIRST matching class found
 *      in a file, silently dropping any additional DAO classes declared in
 *      the same .java file (multiple top-level or nested DAO classes per
 *      file is not rare in these codebases). Now collects every match.
 *   2. classify()/method extraction previously used cls.findAll(MethodDeclaration.class),
 *      which walks the ENTIRE subtree of the class node - including method
 *      bodies. A common Spring JdbcTemplate pattern
 *      (`jdbcTemplate.query(sql, new RowMapper<T>() { public T mapRow(...) {...} })`)
 *      declares an anonymous inner class inline, and findAll() counted that
 *      anonymous class's mapRow() as one of the DAO's OWN methods - inflating
 *      method_count and, downstream, the complexity tier. Switched to
 *      cls.getMethods(), which JavaParser scopes to direct body members of
 *      the class only, not nested/anonymous class bodies.
 *   3. classify() itself had the same recursion problem fix #2 addressed for
 *      method counting: it used cls.findAll(FieldDeclaration.class) and
 *      cls.toString() over the WHOLE subtree, so an outer class that merely
 *      *contains* nested DAO classes (like FirstDao/SecondDao below) picked
 *      up their field types and source text and got classified as a DAO
 *      itself - a false positive that fix #1 exposed (it used to be silently
 *      hidden because the old "return on first match" bug usually returned
 *      this same false-positive outer class and never reached the real
 *      nested DAOs at all). Switched to cls.getFields()/getMethods()/
 *      getConstructors() - all direct-member-only accessors - so
 *      classification only looks at what the class itself actually declares.
 *   4. Coverage gap (post-review, "identify all database patterns"):
 *      classify() only recognized a fixed pre-Boot/legacy pattern set
 *      (JdbcTemplate, Hibernate*, iBatis, plain JDBC, a naming-convention
 *      fallback). Modern non-Spring-Boot-specific DB access - plain JPA/
 *      Hibernate via EntityManager, Spring Data repository interfaces (SQL
 *      usually lives in their @Query annotations), MyBatis mapper interfaces
 *      registered via MapperScannerConfigurer/XML instead of @Mapper, and
 *      jOOQ - was invisible: classified UNKNOWN and therefore skipped
 *      entirely, so ScanCli never even looked at that file's SQL (see
 *      ScanCli's old Pass 5, which only ran SqlExtractor on daoCandidates).
 *      Added detection for all four, and "Repository" to the naming-
 *      convention fallback.
 *   5. Same coverage gap, structural half: a class with genuine embedded SQL
 *      but no recognized DB-access framework pattern (a bespoke helper class,
 *      or a Spring Data repository interface not caught by #4's heuristics)
 *      used to be dropped entirely by the `pattern == UNKNOWN -> continue`
 *      check. Now any class is kept if it EITHER matches a known pattern OR
 *      has its own embedded SQL (via SqlExtractor.extractFromClassMembers),
 *      tagged pattern=UNKNOWN in that case so a human/LLM knows to manually
 *      classify the access framework - "flag, never guess," same philosophy
 *      already applied to unknown_db_access[] and pci_db_warning elsewhere
 *      in this tool. This also removes the double-parse ScanCli used to do
 *      (parse once here for classification, parse again there for SQL) -
 *      DaoCandidate now carries its own sqlFindings.
 *   6. Pass 11/Pass 15 wired in (post-review): discovery is now two passes
 *      over the file list - the first parses every file once and indexes
 *      every class by simple name (needed for HierarchyWalker to resolve
 *      superclasses that live in a DIFFERENT file than the subclass), the
 *      second does classification, hierarchy walking, and per-method branch
 *      decomposition using that index. extendsChain now carries up to 3
 *      levels of superclass (previously always at most 1, since
 *      cls.getExtendedTypes() only ever returns the immediate parent), and
 *      each MethodSignature now carries its own branches (Pass 15) with
 *      oracleSpecific correctly scoped per-branch (Pass 7).
 */
public final class DaoClassDiscovery {

    private static final int MAX_HIERARCHY_DEPTH = 3;

    public enum DaoPattern {
        PLAIN_JDBC, SPRING_JDBC_TEMPLATE, SPRING_HIBERNATE_TEMPLATE,
        HIBERNATE_SESSION_DIRECT, JPA_ENTITY_MANAGER, SPRING_DATA_REPOSITORY,
        JOOQ, IBATIS, MYBATIS, CUSTOM_BASE_CLASS, UNKNOWN
    }

    public record DaoCandidate(
            String className,
            Path file,
            DaoPattern pattern,
            List<String> extendsChain,
            List<MethodSignature> methods,
            List<SqlExtractor.SqlFinding> sqlFindings
    ) {}

    public record MethodSignature(
            String name, List<String> paramTypes, String returnType,
            List<BranchDecomposer.BranchInfo> branches) {}

    /**
     * javaFiles is exposed alongside the count so callers (ScanCli's
     * encoding-mix check) can reuse this single directory walk instead of
     * re-walking srcRoot themselves just to get the same file list back.
     */
    public record DiscoveryResult(List<DaoCandidate> daoCandidates, int totalJavaFilesScanned, List<Path> javaFiles) {}

    private final SqlExtractor sqlExtractor = new SqlExtractor();
    private final BranchDecomposer branchDecomposer = new BranchDecomposer();

    public DiscoveryResult discover(Path srcRoot) throws IOException {
        JavaParserSupport.configure();
        List<Path> javaFiles;
        try (var stream = Files.walk(srcRoot)) {
            javaFiles = stream
                    .filter(p -> p.toString().endsWith(".java"))
                    .sorted() // deterministic order regardless of filesystem
                    .collect(Collectors.toList());
        }

        // Pass 1: parse every file once, index every class by simple name.
        // A subclass's superclass frequently lives in a different file, so
        // hierarchy walking (Pass 11) needs the whole tree indexed before
        // classification can resolve past the immediate parent.
        Map<Path, CompilationUnit> parsedByFile = new LinkedHashMap<>();
        Map<String, ClassOrInterfaceDeclaration> classesBySimpleName = new HashMap<>();
        for (Path file : javaFiles) {
            try {
                CompilationUnit cu = StaticJavaParser.parse(file);
                parsedByFile.put(file, cu);
                for (ClassOrInterfaceDeclaration cls : cu.findAll(ClassOrInterfaceDeclaration.class)) {
                    classesBySimpleName.putIfAbsent(cls.getNameAsString(), cls);
                }
            } catch (Exception parseError) {
                // Deterministic tools fail loudly and move on; they do not
                // silently "infer" a broken file the way an LLM might.
                System.err.println("WARN: could not parse " + file + ": " + parseError.getMessage());
            }
        }
        var hierarchyWalker = new HierarchyWalker(classesBySimpleName);

        // Pass 2: classify + extract, now with the whole-tree class index available.
        List<DaoCandidate> results = new ArrayList<>();
        for (var entry : parsedByFile.entrySet()) {
            results.addAll(classifyFile(entry.getKey(), entry.getValue(), hierarchyWalker));
        }
        return new DiscoveryResult(results, javaFiles.size(), javaFiles);
    }

    private List<DaoCandidate> classifyFile(Path file, CompilationUnit cu, HierarchyWalker hierarchyWalker) {
        List<DaoCandidate> found = new ArrayList<>();
        for (ClassOrInterfaceDeclaration cls : cu.findAll(ClassOrInterfaceDeclaration.class)) {
            DaoPattern pattern = classify(cls);
            List<SqlExtractor.SqlFinding> sqlFindings = sqlExtractor.extractFromClassMembers(cls);
            if (pattern == DaoPattern.UNKNOWN && sqlFindings.isEmpty()) {
                continue; // neither a recognized DB-access pattern nor any embedded SQL of its own
            }

            List<String> extendsChain = hierarchyWalker.walkExtendsChain(cls, MAX_HIERARCHY_DEPTH);

            // getMethods() is scoped to this class's own direct body
            // members - it does NOT recurse into nested/anonymous
            // class bodies the way findAll(MethodDeclaration.class)
            // does, so an inline RowMapper's mapRow() is correctly
            // excluded from this DAO's method count.
            List<MethodSignature> methods = cls.getMethods().stream()
                    .map(m -> new MethodSignature(
                            m.getNameAsString(),
                            m.getParameters().stream().map(p -> p.getType().asString()).collect(Collectors.toList()),
                            m.getType().asString(),
                            branchDecomposer.decompose(m)))
                    .collect(Collectors.toList());

            found.add(new DaoCandidate(
                    cls.getNameAsString(), file, pattern, extendsChain, methods, sqlFindings));
        }
        return found;
    }

    private DaoPattern classify(ClassOrInterfaceDeclaration cls) {
        // getFields()/getMethods()/getConstructors() are all scoped to this
        // class's own direct body members - unlike findAll()/toString(),
        // they do NOT recurse into nested class bodies, so a container class
        // that merely holds other DAO classes is not misclassified as a DAO
        // itself based on its children's fields/source text.
        Set<String> fieldTypes = cls.getFields().stream()
                .flatMap(f -> f.getVariables().stream())
                .map(v -> v.getType().asString())
                .collect(Collectors.toSet());

        Set<String> extendsNames = cls.getExtendedTypes().stream()
                .map(ClassOrInterfaceType::getNameAsString)
                .collect(Collectors.toSet());

        String source = Stream.concat(Stream.concat(
                        cls.getFields().stream().map(Object::toString),
                        cls.getConstructors().stream().map(Object::toString)),
                        cls.getMethods().stream().map(Object::toString))
                .collect(Collectors.joining("\n"));

        if (fieldTypes.contains("SqlMapClient") || fieldTypes.contains("SqlMapClientTemplate")
                || extendsNames.contains("SqlMapClientDaoSupport")) {
            return DaoPattern.IBATIS;
        }
        if (fieldTypes.contains("SqlSession") || fieldTypes.contains("SqlSessionTemplate")
                || cls.getAnnotationByName("Mapper").isPresent()) {
            return DaoPattern.MYBATIS;
        }
        // MyBatis mapper interfaces registered via MapperScannerConfigurer/XML
        // instead of @Mapper carry no distinguishing field or type-level
        // annotation - the only deterministic signal is a method-level
        // @Select/@Insert/@Update/@Delete, which is also where the SQL lives.
        if (cls.isInterface() && cls.getMethods().stream().anyMatch(m ->
                m.getAnnotationByName("Select").isPresent() || m.getAnnotationByName("Insert").isPresent()
                        || m.getAnnotationByName("Update").isPresent() || m.getAnnotationByName("Delete").isPresent())) {
            return DaoPattern.MYBATIS;
        }
        if (fieldTypes.contains("HibernateTemplate") || extendsNames.contains("HibernateDaoSupport")) {
            return DaoPattern.SPRING_HIBERNATE_TEMPLATE;
        }
        if (fieldTypes.contains("SessionFactory")
                && (source.contains("createQuery") || source.contains("createSQLQuery") || source.contains("createCriteria"))) {
            return DaoPattern.HIBERNATE_SESSION_DIRECT;
        }
        // Plain JPA/Hibernate via EntityManager - the ORM access style used by
        // plain Spring, Java EE/Jakarta EE, and Quarkus alike, independent of
        // Spring Boot specifically.
        if (fieldTypes.contains("EntityManager")) {
            return DaoPattern.JPA_ENTITY_MANAGER;
        }
        // Spring Data repository interfaces: no DB-access code is written at
        // all, but @Query(nativeQuery = true, value = "...") on interface
        // methods routinely carries raw Oracle SQL - exactly the signal that
        // needs to surface for migration, not be skipped as "not a DAO".
        if (extendsNames.stream().anyMatch(n -> n.matches(
                "(?i).*(JpaRepository|CrudRepository|PagingAndSortingRepository|ListCrudRepository|ListPagingAndSortingRepository)\\b.*"))) {
            return DaoPattern.SPRING_DATA_REPOSITORY;
        }
        if (fieldTypes.contains("DSLContext")) {
            return DaoPattern.JOOQ;
        }
        if (fieldTypes.contains("JdbcTemplate") || fieldTypes.contains("NamedParameterJdbcTemplate")
                || extendsNames.contains("JdbcDaoSupport")) {
            return DaoPattern.SPRING_JDBC_TEMPLATE;
        }
        if (source.contains("DriverManager.getConnection") || source.contains("prepareStatement(")
                || source.contains("createStatement(")) {
            return DaoPattern.PLAIN_JDBC;
        }
        if (extendsNames.stream().anyMatch(n -> n.matches("(?i).*(BaseDao|AbstractDao|GenericDao|BaseHibernateDao|Repository).*"))) {
            return DaoPattern.CUSTOM_BASE_CLASS;
        }
        return DaoPattern.UNKNOWN;
    }
}
