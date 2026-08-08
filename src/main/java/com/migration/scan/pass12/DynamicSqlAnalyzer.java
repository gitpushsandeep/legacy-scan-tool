package com.migration.scan.pass12;

import com.github.javaparser.StaticJavaParser;
import com.github.javaparser.ast.CompilationUnit;
import com.github.javaparser.ast.ImportDeclaration;
import com.github.javaparser.ast.Node;
import com.github.javaparser.ast.body.ClassOrInterfaceDeclaration;
import com.github.javaparser.ast.body.FieldDeclaration;
import com.github.javaparser.ast.body.MethodDeclaration;
import com.github.javaparser.ast.body.Parameter;
import com.github.javaparser.ast.body.VariableDeclarator;
import com.github.javaparser.ast.expr.*;
import com.github.javaparser.ast.stmt.BlockStmt;
import com.github.javaparser.ast.stmt.ForEachStmt;
import com.github.javaparser.ast.stmt.ForStmt;
import com.github.javaparser.ast.stmt.IfStmt;
import com.github.javaparser.ast.stmt.ReturnStmt;
import com.github.javaparser.ast.stmt.WhileStmt;
import com.migration.scan.parsing.JavaParserSupport;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.*;
import java.util.regex.Pattern;
import java.util.stream.Stream;

/**
 * Pass 12: "unresolved" dynamic SQL. Flags Java code that builds
 * SQL/JPQL/HQL at runtime instead of embedding it as a
 * literal - the case SqlExtractor (Pass 5) structurally cannot see, since it
 * only ever scans whole StringLiteralExpr/TextBlockLiteralExpr nodes and a
 * concatenated fragment like {@code " WHERE id = ?"} does not itself start
 * with a SQL keyword.
 *
 * Idioms covered:
 *   1. String concatenation:      sql = sql + columnName + " FROM " + table;
 *   2. Compound assignment:       sql += " WHERE id = ?";
 *   3. Derived concatenation:     String finalSql = baseSql + " AND x = ?";
 *   4. StringBuilder/StringBuffer/StringJoiner: sb.append(...) / sj.add(...)
 *   5. String.format(...) / "...".formatted(...) / MessageFormat.format(...)
 *   6. String.join(...) used to assemble clause fragments
 *   7. Class-FIELD builders/strings grown across several methods of the same
 *      DAO (a StringBuilder field appended to by appendWhere()/appendOrderBy()
 *      helper methods is a very common legacy shape a per-method-only walk
 *      cannot see).
 *   8. Same-class helper methods that BUILD and RETURN SQL, then get handed
 *      straight to a sink elsewhere in the class (`stmt.executeQuery(buildSql())`).
 *   9. Dynamic query "sinks" - the point a built string is actually executed:
 *      stmt.executeQuery(sql), entityManager.createNativeQuery(sql),
 *      jdbcTemplate.query(sql, ...), session.createSQLQuery(sql), etc. Sink
 *      confidence is downgraded (not dropped) when the receiver's declared
 *      type/name gives no hint it is actually a JDBC/JPA/Hibernate/MyBatis/
 *      jOOQ object, since method names like "execute"/"update"/"query" are
 *      also common on unrelated types and this tool has no classpath-wide
 *      symbol resolution for the scanned project's own dependencies.
 *  10. JPA Criteria API / Spring Data Specification-based dynamic query
 *      building (structural, not string-based - detected by type usage
 *      combined with conditional/loop branching in the same method).
 *
 * What is deliberately reported as UNRESOLVED rather than guessed: a String
 * sourced from {@code ResourceBundle.getString(...)} / {@code Properties
 * .getProperty(...)} and then handed to a sink. This tool cannot verify
 * that value's content or shape without reading arbitrary external resource
 * files at a dynamically-computed key, so - per this project's "flag, never
 * guess" policy (see ScanManifest.UnknownDbAccess) - it surfaces as a
 * structured MANUAL_REVIEW entry instead of being silently dropped or
 * silently misreported as resolved dynamic SQL.
 *
 * This is a heuristic AST walk, not full data-flow analysis. Local variables,
 * method parameters, and fields of the SAME class are tracked; propagation
 * across class boundaries, collections, or into called library code is not
 * attempted.
 *
 * Usage (standalone):
 *   java -cp legacy-scan-tool.jar com.migration.scan.pass12.DynamicSqlAnalyzer <source-directory> [--json]
 */
public class DynamicSqlAnalyzer {

    /** Keywords that, found inside a string literal/text block, mark it as SQL/JPQL-related. */
    private static final Pattern SQL_KEYWORD_PATTERN = Pattern.compile(
            "\\b(SELECT|INSERT\\s+INTO|UPDATE|DELETE\\s+FROM|FROM|WHERE|JOIN|SET|GROUP\\s+BY|ORDER\\s+BY|VALUES)\\b",
            Pattern.CASE_INSENSITIVE
    );

    /** Variable/parameter name hints that raise confidence this is really query-building code. */
    private static final Pattern LIKELY_NAME_PATTERN = Pattern.compile(
            "(?i)^(sql|query|hql|jpql|stmt|statement|sb|sqlBuilder|queryBuilder|builder)\\w*$"
    );

    /** Receiver name hints that this is really a DB-access handle (used to keep sink confidence HIGH
     *  when the declared type can't be resolved to a known DB-access type either). */
    private static final Pattern DB_RECEIVER_NAME_PATTERN = Pattern.compile(
            "(?i)^(stmt|statement|ps|preparedStatement|cs|callableStatement|conn|connection|" +
                    "session|em|entityManager|jdbcTemplate|namedParameterJdbcTemplate|template|" +
                    "sqlSession|dsl|dslContext|repository|repo|dao)\\w*$"
    );

    private static final Set<String> BUILDER_TYPES = Set.of("StringBuilder", "StringBuffer", "StringJoiner");
    private static final Set<String> APPEND_METHOD_NAMES = Set.of("append", "add");

    /** Methods where a query string is actually handed off for execution. */
    private static final Set<String> SINK_METHOD_NAMES = Set.of(
            "executeQuery", "executeUpdate", "execute", "prepareStatement", "prepareCall",
            "createQuery", "createNativeQuery", "createSQLQuery", "createNamedQuery",
            "query", "queryForObject", "queryForList", "queryForMap", "update", "batchUpdate"
    );

    /** Declared types that make a sink call site's receiver unambiguously DB-access related. */
    private static final Set<String> DB_RECEIVER_TYPES = Set.of(
            "Statement", "PreparedStatement", "CallableStatement", "Connection",
            "EntityManager", "Session", "SessionFactory", "JdbcTemplate",
            "NamedParameterJdbcTemplate", "SqlSession", "DSLContext"
    );

    /** Types that signal JPA Criteria API / Specification-based dynamic query building. */
    private static final Set<String> CRITERIA_TYPES = Set.of(
            "CriteriaBuilder", "CriteriaQuery", "CriteriaUpdate", "CriteriaDelete", "Predicate", "Specification"
    );

    /** Receiver types/names for resource-lookup calls whose result cannot be verified statically. */
    private static final Set<String> EXTERNAL_SOURCE_TYPES = Set.of("ResourceBundle", "Properties");
    private static final Pattern EXTERNAL_SOURCE_NAME_PATTERN = Pattern.compile(
            "(?i)^(bundle|resourceBundle|props|properties|config|configuration)\\w*$"
    );
    private static final Set<String> EXTERNAL_SOURCE_METHODS = Set.of("getString", "getProperty");

    private enum VarKind { STRING, BUILDER, OTHER }

    /** Per-variable tracked state - shared by locals, parameters, and (uniquely) class fields. */
    private static class VarState {
        final VarKind kind;
        final String declaredType;
        boolean sqlRelated;
        boolean externalUnresolved; // true once traced back to a ResourceBundle/Properties lookup

        VarState(VarKind kind, String declaredType, boolean sqlRelated) {
            this.kind = kind;
            this.declaredType = declaredType;
            this.sqlRelated = sqlRelated;
        }
    }

    public enum Confidence { HIGH, MEDIUM, LOW }

    public record Finding(
            String file,
            String className,
            String methodName,
            int line,
            String variable,
            String patternType,
            Confidence confidence,
            String snippet
    ) {}

    /** A value that reached a sink but whose origin (ResourceBundle/Properties) can't be verified statically. */
    public record UnresolvedFinding(
            String file,
            String className,
            String methodName,
            int line,
            String variable,
            String source,
            String snippet
    ) {}

    public record AnalysisResult(List<Finding> findings, List<UnresolvedFinding> unresolved) {}

    public static void main(String[] args) throws IOException {
        if (args.length < 1) {
            System.err.println("Usage: DynamicSqlAnalyzer <source-directory> [--json]");
            System.exit(1);
        }

        Path root = Paths.get(args[0]);
        boolean jsonOutput = args.length > 1 && "--json".equalsIgnoreCase(args[1]);

        DynamicSqlAnalyzer analyzer = new DynamicSqlAnalyzer();
        List<Finding> findings = new ArrayList<>();
        List<UnresolvedFinding> unresolved = new ArrayList<>();
        try (Stream<Path> paths = Files.walk(root)) {
            for (Path p : paths.filter(p -> p.toString().endsWith(".java")).sorted().toList()) {
                try {
                    var result = analyzer.analyzeFile(p);
                    findings.addAll(result.findings());
                    unresolved.addAll(result.unresolved());
                } catch (Exception e) {
                    System.err.println("Could not analyze " + p + ": " + e.getMessage());
                }
            }
        }

        if (jsonOutput) {
            printJson(findings, unresolved);
        } else {
            printReport(findings, unresolved);
        }
    }

    // ---------------------------------------------------------------------
    // Entry points
    // ---------------------------------------------------------------------

    public AnalysisResult analyzeFile(Path file) throws IOException {
        JavaParserSupport.configure();
        CompilationUnit cu = StaticJavaParser.parse(file);
        return analyzeCompilationUnit(file.toString(), cu);
    }

    public AnalysisResult analyzeCompilationUnit(String fileName, CompilationUnit cu) {
        List<Finding> findings = new ArrayList<>();
        List<UnresolvedFinding> unresolved = new ArrayList<>();
        Set<String> seenKeys = new HashSet<>();
        Set<String> staticStringImports = computeStaticStringImports(cu);

        for (ClassOrInterfaceDeclaration cls : cu.findAll(ClassOrInterfaceDeclaration.class)) {
            analyzeClass(fileName, cls, staticStringImports, findings, unresolved, seenKeys);
        }
        return new AnalysisResult(findings, unresolved);
    }

    /** import static java.lang.String.format; / import static java.lang.String.*; -> {"format","join"} etc. */
    private Set<String> computeStaticStringImports(CompilationUnit cu) {
        Set<String> names = new HashSet<>();
        for (ImportDeclaration imp : cu.getImports()) {
            if (!imp.isStatic()) continue;
            String full = imp.getNameAsString();
            if (imp.isAsterisk() && "java.lang.String".equals(full)) {
                names.add("format");
                names.add("join");
            } else if ("java.lang.String.format".equals(full)) {
                names.add("format");
            } else if ("java.lang.String.join".equals(full)) {
                names.add("join");
            }
        }
        return names;
    }

    // ---------------------------------------------------------------------
    // Per-class analysis: two passes so that (a) a field grown across
    // several methods and (b) a same-class helper method's return value are
    // both known BEFORE the pass that emits findings runs, regardless of
    // which order the methods happen to be declared in.
    // ---------------------------------------------------------------------

    private void analyzeClass(String fileName, ClassOrInterfaceDeclaration cls, Set<String> staticStringImports,
                               List<Finding> findings, List<UnresolvedFinding> unresolved, Set<String> seenKeys) {
        String className = cls.getNameAsString();
        Map<String, VarState> classFields = new LinkedHashMap<>();
        for (FieldDeclaration fd : cls.getFields()) {
            for (VariableDeclarator vd : fd.getVariables()) {
                classFields.put(vd.getNameAsString(),
                        newVarState(vd.getTypeAsString(), vd.getNameAsString(), vd.getInitializer().orElse(null)));
            }
        }

        List<MethodDeclaration> methods = cls.getMethods();
        Set<String> sqlBuildingMethods = new HashSet<>();

        // Phase 1 (prescan, emit=false): seeds classFields.sqlRelated from
        // whichever method happens to grow it, and populates
        // sqlBuildingMethods from every method's return statements - both
        // independent of method declaration order.
        for (MethodDeclaration m : methods) {
            walkMethod(fileName, className, m, classFields, staticStringImports, sqlBuildingMethods,
                    null, null, null);
        }

        // Phase 2 (real pass, emit=true): classFields/sqlBuildingMethods now
        // reflect the whole class, not just what one method alone can see.
        for (MethodDeclaration m : methods) {
            walkMethod(fileName, className, m, classFields, staticStringImports, sqlBuildingMethods,
                    findings, unresolved, seenKeys);
        }

        checkCriteriaPattern(fileName, className, cls, findings, seenKeys);
    }

    private void walkMethod(String fileName, String className, MethodDeclaration method,
                             Map<String, VarState> classFields, Set<String> staticStringImports,
                             Set<String> sqlBuildingMethods,
                             List<Finding> findings, List<UnresolvedFinding> unresolved, Set<String> seenKeys) {
        Optional<BlockStmt> body = method.getBody();
        if (body.isEmpty()) return;
        String methodName = method.getNameAsString();

        Map<String, VarState> tracked = new LinkedHashMap<>();
        for (Parameter p : method.getParameters()) {
            VarState state = newVarState(p.getTypeAsString(), p.getNameAsString(), null);
            // An incoming String param named like "sql"/"query" is itself a
            // signal worth carrying: a helper that receives already-built
            // SQL and executes it is the same risk shape as building it
            // in-method, just one hop removed.
            if (state.kind == VarKind.STRING && LIKELY_NAME_PATTERN.matcher(p.getNameAsString()).matches()) {
                state.sqlRelated = true;
            }
            tracked.put(p.getNameAsString(), state);
        }

        body.get().walk(Node.TreeTraversal.PREORDER, node -> {
            if (node instanceof VariableDeclarator vd) {
                handleDeclaration(vd, tracked, classFields, fileName, className, methodName, findings, seenKeys);
            } else if (node instanceof AssignExpr ae) {
                handleAssignment(ae, tracked, classFields, fileName, className, methodName, findings, seenKeys);
            } else if (node instanceof MethodCallExpr mce) {
                handleAppendOrAddCall(mce, tracked, classFields, fileName, className, methodName, findings, seenKeys);
                handleTemplatedConstruction(mce, tracked, classFields, staticStringImports,
                        fileName, className, methodName, findings, seenKeys);
                handleExternalSourceCall(mce, tracked, classFields);
                handleSinkCall(mce, tracked, classFields, sqlBuildingMethods,
                        fileName, className, methodName, findings, unresolved, seenKeys);
            } else if (node instanceof ReturnStmt rs) {
                recordIfSqlBuildingReturn(rs, tracked, classFields, methodName, sqlBuildingMethods);
            }
        });
    }

    // ---------------------------------------------------------------------
    // Variable state construction (declarations, parameters, fields)
    // ---------------------------------------------------------------------

    private VarState newVarState(String typeName, String varName, Expression init) {
        String effectiveType = typeName;
        if ("var".equals(typeName)) {
            effectiveType = inferVarType(init);
            if (effectiveType == null) {
                return new VarState(VarKind.OTHER, "var", false);
            }
        }

        if ("String".equals(effectiveType)) {
            boolean sqlRelated = init != null && containsSqlKeyword(init);
            return new VarState(VarKind.STRING, effectiveType, sqlRelated);
        }
        if (BUILDER_TYPES.contains(effectiveType)) {
            boolean sqlRelated = init instanceof ObjectCreationExpr oce
                    && oce.getArguments().stream().anyMatch(this::containsSqlKeyword);
            return new VarState(VarKind.BUILDER, effectiveType, sqlRelated);
        }
        return new VarState(VarKind.OTHER, effectiveType, false);
    }

    /** Syntactic `var` inference: no symbol solver / classpath is needed for the shapes this tool cares about. */
    private String inferVarType(Expression init) {
        if (init == null) return null;
        if (init instanceof ObjectCreationExpr oce && BUILDER_TYPES.contains(oce.getTypeAsString())) {
            return oce.getTypeAsString();
        }
        if (init instanceof StringLiteralExpr || init instanceof TextBlockLiteralExpr) {
            return "String";
        }
        if (init instanceof BinaryExpr be && be.getOperator() == BinaryExpr.Operator.PLUS) {
            return "String";
        }
        if (init instanceof MethodCallExpr mce && "toString".equals(mce.getNameAsString())) {
            return "String";
        }
        return null;
    }

    // ---------------------------------------------------------------------
    // Declaration handling: String sql = "..."; String x = base + "...";
    // var sql = "..."; StringBuilder/StringBuffer/StringJoiner sb = new StringBuilder(...);
    // ---------------------------------------------------------------------

    private void handleDeclaration(VariableDeclarator vd, Map<String, VarState> tracked, Map<String, VarState> classFields,
                                    String fileName, String className, String methodName,
                                    List<Finding> findings, Set<String> seenKeys) {
        String typeName = vd.getTypeAsString();
        String varName = vd.getNameAsString();
        Optional<Expression> init = vd.getInitializer();

        VarState state = newVarState(typeName, varName, init.orElse(null));
        String derivedFrom = init.map(e -> findTrackedSqlReference(e, tracked, classFields)).orElse(null);
        if (derivedFrom != null && state.kind == VarKind.STRING) {
            state.sqlRelated = true;
        }
        tracked.put(varName, state);

        // e.g. String finalSql = baseSql + " AND x = ?";  -- concatenation happening
        // right at declaration time, derived from an already SQL-related variable.
        if (derivedFrom != null && state.kind == VarKind.STRING) {
            addFinding(findings, seenKeys, fileName, className, methodName,
                    vd.getBegin().map(p -> p.line).orElse(-1), varName,
                    "STRING_CONCATENATION", confidenceFor(varName), truncate(vd.toString()));
        }
    }

    // ---------------------------------------------------------------------
    // Assignment handling: sql = sql + columnName + " FROM " + table;  /  sql += "...";
    // Also resolves the target against classFields when it isn't a local
    // (this.sql = ... / sql = ... where sql is a field, not shadowed by a local).
    // ---------------------------------------------------------------------

    private void handleAssignment(AssignExpr ae, Map<String, VarState> tracked, Map<String, VarState> classFields,
                                   String fileName, String className, String methodName,
                                   List<Finding> findings, Set<String> seenKeys) {
        String name = targetName(ae.getTarget());
        if (name == null) return;

        VarState state = tracked.containsKey(name) ? tracked.get(name) : classFields.get(name);
        if (state == null || state.kind != VarKind.STRING) return;

        boolean isPlusAssign = ae.getOperator() == AssignExpr.Operator.PLUS;
        boolean selfConcatenation = referencesVariable(ae.getValue(), name);
        boolean rhsHasSqlKeyword = containsSqlKeyword(ae.getValue());
        boolean rhsDerivedFromOtherTracked = findTrackedSqlReference(ae.getValue(), tracked, classFields) != null;

        if (state.sqlRelated && (isPlusAssign || selfConcatenation)) {
            addFinding(findings, seenKeys, fileName, className, methodName,
                    ae.getBegin().map(p -> p.line).orElse(-1), name,
                    "STRING_CONCATENATION", confidenceFor(name), truncate(ae.toString()));
        } else if (!state.sqlRelated && rhsDerivedFromOtherTracked) {
            addFinding(findings, seenKeys, fileName, className, methodName,
                    ae.getBegin().map(p -> p.line).orElse(-1), name,
                    "STRING_CONCATENATION", confidenceFor(name), truncate(ae.toString()));
        }

        if (rhsHasSqlKeyword || rhsDerivedFromOtherTracked) {
            state.sqlRelated = true;
        }
    }

    /** `sql = ...` -> "sql"; `this.sql = ...` -> "sql" (field access via explicit this). Anything else -> null. */
    private String targetName(Expression target) {
        if (target instanceof NameExpr ne) return ne.getNameAsString();
        if (target instanceof FieldAccessExpr fae && fae.getScope().isThisExpr()) return fae.getNameAsString();
        return null;
    }

    private boolean referencesVariable(Expression expr, String name) {
        return expr.findAll(NameExpr.class).stream().anyMatch(ne -> ne.getNameAsString().equals(name))
                || expr.findAll(FieldAccessExpr.class).stream()
                    .anyMatch(fae -> fae.getScope().isThisExpr() && fae.getNameAsString().equals(name));
    }

    /** Finds a reference inside expr to a variable (local, param, or field) already tracked as SQL-related. */
    private String findTrackedSqlReference(Expression expr, Map<String, VarState> tracked, Map<String, VarState> classFields) {
        for (NameExpr ne : expr.findAll(NameExpr.class)) {
            String n = ne.getNameAsString();
            VarState s = tracked.containsKey(n) ? tracked.get(n) : classFields.get(n);
            if (s != null && s.sqlRelated) return n;
        }
        for (FieldAccessExpr fae : expr.findAll(FieldAccessExpr.class)) {
            if (!fae.getScope().isThisExpr()) continue;
            VarState s = classFields.get(fae.getNameAsString());
            if (s != null && s.sqlRelated) return fae.getNameAsString();
        }
        return null;
    }

    /** Same as findTrackedSqlReference, but for values sourced from an unresolved external lookup. */
    private String findExternalUnresolvedReference(Expression expr, Map<String, VarState> tracked, Map<String, VarState> classFields) {
        for (NameExpr ne : expr.findAll(NameExpr.class)) {
            String n = ne.getNameAsString();
            VarState s = tracked.containsKey(n) ? tracked.get(n) : classFields.get(n);
            if (s != null && s.externalUnresolved && !s.sqlRelated) return n;
        }
        return null;
    }

    // ---------------------------------------------------------------------
    // StringBuilder/StringBuffer/StringJoiner .append(...)/.add(...), incl. chained calls
    // ---------------------------------------------------------------------

    private void handleAppendOrAddCall(MethodCallExpr mce, Map<String, VarState> tracked, Map<String, VarState> classFields,
                                        String fileName, String className, String methodName,
                                        List<Finding> findings, Set<String> seenKeys) {
        if (!APPEND_METHOD_NAMES.contains(mce.getNameAsString())) return;
        if (mce.getScope().isEmpty()) return;

        String rootVar = resolveRootVariable(mce.getScope().get());
        if (rootVar == null) return;

        VarState state = tracked.containsKey(rootVar) ? tracked.get(rootVar) : classFields.get(rootVar);
        if (state == null || state.kind != VarKind.BUILDER) return;

        boolean argHasSqlKeyword = mce.getArguments().stream().anyMatch(this::containsSqlKeyword);

        if (state.sqlRelated) {
            addFinding(findings, seenKeys, fileName, className, methodName,
                    mce.getBegin().map(p -> p.line).orElse(-1), rootVar,
                    "BUILDER_APPEND", confidenceFor(rootVar), truncate(mce.toString()));
        }

        if (argHasSqlKeyword) {
            state.sqlRelated = true;
        }
    }

    /** Walks down a possibly-chained call (sb.append("a").append("b")) to the root variable name. */
    private String resolveRootVariable(Expression scope) {
        if (scope instanceof NameExpr ne) {
            return ne.getNameAsString();
        }
        if (scope instanceof FieldAccessExpr fae && fae.getScope().isThisExpr()) {
            return fae.getNameAsString();
        }
        if (scope instanceof MethodCallExpr mce && mce.getScope().isPresent()) {
            return resolveRootVariable(mce.getScope().get());
        }
        return null;
    }

    // ---------------------------------------------------------------------
    // String.format(...) / "...".formatted(...) / String.join(...) /
    // MessageFormat.format(...) used to assemble query text.
    // ---------------------------------------------------------------------

    private void handleTemplatedConstruction(MethodCallExpr mce, Map<String, VarState> tracked, Map<String, VarState> classFields,
                                              Set<String> staticStringImports,
                                              String fileName, String className, String methodName,
                                              List<Finding> findings, Set<String> seenKeys) {
        String name = mce.getNameAsString();

        if ("formatted".equals(name) && mce.getScope().isPresent()) {
            Expression scope = mce.getScope().get();
            boolean scopeHasKeyword = containsSqlKeyword(scope);
            boolean scopeDerived = findTrackedSqlReference(scope, tracked, classFields) != null;
            if (scopeHasKeyword || scopeDerived) {
                addFinding(findings, seenKeys, fileName, className, methodName,
                        mce.getBegin().map(p -> p.line).orElse(-1), "<inline>",
                        "STRING_FORMATTED", Confidence.MEDIUM, truncate(mce.toString()));
            }
            return;
        }

        boolean isFormat = "format".equals(name);
        boolean isJoin = "join".equals(name);
        boolean isMessageFormat = "format".equals(name) && mce.getScope()
                .filter(s -> s instanceof NameExpr ne && "MessageFormat".equals(ne.getNameAsString())).isPresent();

        if (isMessageFormat) {
            boolean hasSqlKeyword = mce.getArguments().stream().anyMatch(this::containsSqlKeyword)
                    || mce.getArguments().stream().anyMatch(a -> findTrackedSqlReference(a, tracked, classFields) != null);
            if (hasSqlKeyword) {
                addFinding(findings, seenKeys, fileName, className, methodName,
                        mce.getBegin().map(p -> p.line).orElse(-1), "<inline>",
                        "MESSAGE_FORMAT", Confidence.MEDIUM, truncate(mce.toString()));
            }
            return;
        }

        if (!isFormat && !isJoin) return;

        boolean scopeIsString = mce.getScope()
                .filter(s -> s instanceof NameExpr ne && "String".equals(ne.getNameAsString()))
                .isPresent();
        boolean staticImported = mce.getScope().isEmpty() && staticStringImports.contains(name);
        if (!scopeIsString && !staticImported) return;

        boolean hasSqlKeyword = mce.getArguments().stream().anyMatch(this::containsSqlKeyword);
        if (!hasSqlKeyword) return;

        addFinding(findings, seenKeys, fileName, className, methodName,
                mce.getBegin().map(p -> p.line).orElse(-1), "<inline>",
                isFormat ? "STRING_FORMAT" : "STRING_JOIN", Confidence.MEDIUM, truncate(mce.toString()));
    }

    // ---------------------------------------------------------------------
    // ResourceBundle.getString(...) / Properties.getProperty(...): the
    // README's own residual list ("MessageFormat, ResourceBundle, DB-lookup
    // chains this tool could not trace"). Content can't be verified without
    // reading an arbitrary resource file at a dynamically-computed key, so
    // this only marks the ASSIGNED variable as externalUnresolved - it does
    // NOT emit a finding by itself. A finding is only emitted if that value
    // later reaches a sink (see handleSinkCall), same as sqlRelated values.
    // ---------------------------------------------------------------------

    private void handleExternalSourceCall(MethodCallExpr mce, Map<String, VarState> tracked, Map<String, VarState> classFields) {
        if (!EXTERNAL_SOURCE_METHODS.contains(mce.getNameAsString())) return;
        if (mce.getScope().isEmpty()) return;

        String rootVar = resolveRootVariable(mce.getScope().get());
        if (rootVar == null) return;
        VarState receiverState = tracked.containsKey(rootVar) ? tracked.get(rootVar) : classFields.get(rootVar);

        boolean looksLikeExternalSource = (receiverState != null && EXTERNAL_SOURCE_TYPES.contains(receiverState.declaredType))
                || EXTERNAL_SOURCE_NAME_PATTERN.matcher(rootVar).matches();
        if (!looksLikeExternalSource) return;

        Node parent = mce.getParentNode().orElse(null);
        if (parent instanceof VariableDeclarator pvd && pvd.getInitializer().isPresent() && pvd.getInitializer().get() == mce) {
            VarState state = tracked.get(pvd.getNameAsString());
            if (state != null && state.kind == VarKind.STRING) {
                state.externalUnresolved = true;
            }
        } else if (parent instanceof AssignExpr pae && pae.getValue() == mce) {
            String name = targetName(pae.getTarget());
            VarState state = name == null ? null : (tracked.containsKey(name) ? tracked.get(name) : classFields.get(name));
            if (state != null && state.kind == VarKind.STRING) {
                state.externalUnresolved = true;
            }
        }
    }

    // ---------------------------------------------------------------------
    // Sink detection: where a dynamically-built (or externally-sourced,
    // unverifiable) string is actually executed as a query.
    // ---------------------------------------------------------------------

    private void handleSinkCall(MethodCallExpr mce, Map<String, VarState> tracked, Map<String, VarState> classFields,
                                 Set<String> sqlBuildingMethods,
                                 String fileName, String className, String methodName,
                                 List<Finding> findings, List<UnresolvedFinding> unresolved, Set<String> seenKeys) {
        if (!SINK_METHOD_NAMES.contains(mce.getNameAsString())) return;

        String receiverRootVar = mce.getScope().map(this::resolveRootVariable).orElse(null);
        Confidence receiverConfidence = sinkReceiverConfidence(receiverRootVar, tracked, classFields);

        for (Expression arg : mce.getArguments()) {
            String refVar = findTrackedSqlReference(arg, tracked, classFields);
            if (refVar != null) {
                addFinding(findings, seenKeys, fileName, className, methodName,
                        mce.getBegin().map(p -> p.line).orElse(-1), refVar,
                        "DYNAMIC_QUERY_SINK", receiverConfidence, truncate(mce.toString()));
                return;
            }

            String builtByHelper = helperMethodReference(arg, sqlBuildingMethods);
            if (builtByHelper != null) {
                addFinding(findings, seenKeys, fileName, className, methodName,
                        mce.getBegin().map(p -> p.line).orElse(-1), builtByHelper + "()",
                        "DYNAMIC_QUERY_SINK", Confidence.MEDIUM, truncate(mce.toString()));
                return;
            }

            String externalVar = findExternalUnresolvedReference(arg, tracked, classFields);
            if (externalVar != null && unresolved != null) {
                if (seenKeys.add(fileName + "|" + methodName + "|UNRESOLVED|" + mce.getBegin().map(p -> p.line).orElse(-1))) {
                    unresolved.add(new UnresolvedFinding(fileName, className, methodName,
                            mce.getBegin().map(p -> p.line).orElse(-1), externalVar,
                            "ResourceBundle/Properties", truncate(mce.toString())));
                }
                return;
            }
        }
    }

    /** arg is a bare call (or this.call) to a same-class method already known to build/return SQL. */
    private String helperMethodReference(Expression arg, Set<String> sqlBuildingMethods) {
        if (arg instanceof MethodCallExpr mce
                && (mce.getScope().isEmpty() || mce.getScope().get().isThisExpr())
                && sqlBuildingMethods.contains(mce.getNameAsString())) {
            return mce.getNameAsString();
        }
        return null;
    }

    private Confidence sinkReceiverConfidence(String receiverRootVar, Map<String, VarState> tracked, Map<String, VarState> classFields) {
        if (receiverRootVar == null) return Confidence.MEDIUM; // e.g. a static call or unresolved scope shape
        VarState receiverState = tracked.containsKey(receiverRootVar) ? tracked.get(receiverRootVar) : classFields.get(receiverRootVar);
        if (receiverState != null && DB_RECEIVER_TYPES.contains(receiverState.declaredType)) return Confidence.HIGH;
        if (DB_RECEIVER_NAME_PATTERN.matcher(receiverRootVar).matches()) return Confidence.HIGH;
        return Confidence.MEDIUM; // method name matched, but nothing ties the receiver to a known DB-access type
    }

    // ---------------------------------------------------------------------
    // Same-class helper methods that build and RETURN SQL - so a call to
    // one from elsewhere in the class can still reach handleSinkCall above.
    // ---------------------------------------------------------------------

    private void recordIfSqlBuildingReturn(ReturnStmt rs, Map<String, VarState> tracked, Map<String, VarState> classFields,
                                            String methodName, Set<String> sqlBuildingMethods) {
        Optional<Expression> expr = rs.getExpression();
        if (expr.isEmpty()) return;
        Expression e = expr.get();

        boolean returnsSqlRelated = containsSqlKeyword(e) || findTrackedSqlReference(e, tracked, classFields) != null;
        // sb.toString() where sb is a SQL-related builder - findTrackedSqlReference
        // already matches this since it finds the "sb" NameExpr inside the call.
        if (returnsSqlRelated) {
            sqlBuildingMethods.add(methodName);
        }
    }

    // ---------------------------------------------------------------------
    // JPA Criteria API / Spring Data Specification - structural dynamic query building
    // ---------------------------------------------------------------------

    private void checkCriteriaPattern(String fileName, String className, ClassOrInterfaceDeclaration cls,
                                       List<Finding> findings, Set<String> seenKeys) {
        for (MethodDeclaration method : cls.getMethods()) {
            Optional<BlockStmt> body = method.getBody();
            if (body.isEmpty()) continue;

            boolean usesCriteriaTypes = method.getParameters().stream()
                    .anyMatch(p -> CRITERIA_TYPES.contains(p.getTypeAsString()))
                    || body.get().findAll(VariableDeclarator.class).stream()
                        .anyMatch(vd -> CRITERIA_TYPES.contains(vd.getTypeAsString()));
            if (!usesCriteriaTypes) continue;

            boolean hasDynamicBranching = !body.get().findAll(IfStmt.class).isEmpty()
                    || !body.get().findAll(ForEachStmt.class).isEmpty()
                    || !body.get().findAll(ForStmt.class).isEmpty()
                    || !body.get().findAll(WhileStmt.class).isEmpty();
            if (!hasDynamicBranching) continue;

            addFinding(findings, seenKeys, fileName, className, method.getNameAsString(),
                    method.getBegin().map(p -> p.line).orElse(-1), "<criteria/specification>",
                    "CRITERIA_API_DYNAMIC_QUERY", Confidence.HIGH,
                    truncate(method.getDeclarationAsString(false, false, false)));
        }
    }

    // ---------------------------------------------------------------------
    // Helpers
    // ---------------------------------------------------------------------

    private boolean containsSqlKeyword(Expression expr) {
        return expr.findAll(StringLiteralExpr.class).stream()
                    .anyMatch(lit -> SQL_KEYWORD_PATTERN.matcher(lit.asString()).find())
                || expr.findAll(TextBlockLiteralExpr.class).stream()
                    .anyMatch(lit -> SQL_KEYWORD_PATTERN.matcher(lit.asString()).find());
    }

    private Confidence confidenceFor(String variableName) {
        return LIKELY_NAME_PATTERN.matcher(variableName).matches() ? Confidence.HIGH : Confidence.MEDIUM;
    }

    private void addFinding(List<Finding> findings, Set<String> seenKeys,
                             String fileName, String className, String methodName, int line,
                             String variable, String patternType, Confidence confidence, String snippet) {
        if (findings == null) return; // Phase 1 prescan: state mutation only, no findings emitted
        String key = fileName + "|" + methodName + "|" + patternType + "|" + variable + "|" + line;
        if (!seenKeys.add(key)) return;
        findings.add(new Finding(fileName, className, methodName, line, variable, patternType, confidence, snippet));
    }

    private String truncate(String s) {
        s = s.replaceAll("\\s+", " ").trim();
        return s.length() > 140 ? s.substring(0, 137) + "..." : s;
    }

    // ---------------------------------------------------------------------
    // Output (standalone CLI)
    // ---------------------------------------------------------------------

    private static void printReport(List<Finding> findings, List<UnresolvedFinding> unresolved) {
        if (findings.isEmpty() && unresolved.isEmpty()) {
            System.out.println("No dynamic query construction patterns found.");
            return;
        }

        System.out.println(findings.size() + " potential dynamic query construction site(s) found:\n");
        Map<String, List<Finding>> byFile = new LinkedHashMap<>();
        for (Finding f : findings) {
            byFile.computeIfAbsent(f.file(), k -> new ArrayList<>()).add(f);
        }
        for (Map.Entry<String, List<Finding>> entry : byFile.entrySet()) {
            System.out.println(entry.getKey());
            for (Finding f : entry.getValue()) {
                System.out.printf("  [%s] %s.%s():%d  var=%s  confidence=%s%n      %s%n",
                        f.patternType(), f.className(), f.methodName(), f.line(), f.variable(), f.confidence(), f.snippet());
            }
            System.out.println();
        }

        if (!unresolved.isEmpty()) {
            System.out.println(unresolved.size() + " site(s) need MANUAL_REVIEW (externally-sourced value, cannot verify statically):\n");
            for (UnresolvedFinding u : unresolved) {
                System.out.printf("  %s  %s.%s():%d  var=%s  source=%s%n      %s%n",
                        u.file(), u.className(), u.methodName(), u.line(), u.variable(), u.source(), u.snippet());
            }
        }
    }

    private static void printJson(List<Finding> findings, List<UnresolvedFinding> unresolved) {
        StringBuilder json = new StringBuilder("{\n  \"findings\": [\n");
        for (int i = 0; i < findings.size(); i++) {
            Finding f = findings.get(i);
            json.append("    {\n")
                .append("      \"file\": \"").append(escape(f.file())).append("\",\n")
                .append("      \"class\": \"").append(escape(f.className())).append("\",\n")
                .append("      \"method\": \"").append(escape(f.methodName())).append("\",\n")
                .append("      \"line\": ").append(f.line()).append(",\n")
                .append("      \"variable\": \"").append(escape(f.variable())).append("\",\n")
                .append("      \"patternType\": \"").append(f.patternType()).append("\",\n")
                .append("      \"confidence\": \"").append(f.confidence()).append("\",\n")
                .append("      \"snippet\": \"").append(escape(f.snippet())).append("\"\n")
                .append("    }").append(i < findings.size() - 1 ? "," : "").append("\n");
        }
        json.append("  ],\n  \"unresolved\": [\n");
        for (int i = 0; i < unresolved.size(); i++) {
            UnresolvedFinding u = unresolved.get(i);
            json.append("    {\n")
                .append("      \"file\": \"").append(escape(u.file())).append("\",\n")
                .append("      \"class\": \"").append(escape(u.className())).append("\",\n")
                .append("      \"method\": \"").append(escape(u.methodName())).append("\",\n")
                .append("      \"line\": ").append(u.line()).append(",\n")
                .append("      \"variable\": \"").append(escape(u.variable())).append("\",\n")
                .append("      \"source\": \"").append(escape(u.source())).append("\",\n")
                .append("      \"snippet\": \"").append(escape(u.snippet())).append("\"\n")
                .append("    }").append(i < unresolved.size() - 1 ? "," : "").append("\n");
        }
        json.append("  ]\n}");
        System.out.println(json);
    }

    private static String escape(String s) {
        return s.replace("\\", "\\\\").replace("\"", "\\\"");
    }
}
