package com.migration.scan.pass12;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;

import static org.junit.jupiter.api.Assertions.*;

class DynamicSqlAnalyzerTest {

    private final DynamicSqlAnalyzer analyzer = new DynamicSqlAnalyzer();

    private DynamicSqlAnalyzer.AnalysisResult analyze(Path dir, String className, String source) throws IOException {
        Path file = dir.resolve(className + ".java");
        Files.writeString(file, source);
        return analyzer.analyzeFile(file);
    }

    @Test
    void varTypedSqlConcatenationIsDetected(@TempDir Path dir) throws IOException {
        // Gap fix: `var` locals previously weren't tracked at all, since
        // handleDeclaration only recognized the literal type text "String".
        String source = """
                public class VarDao {
                    void run() {
                        var sql = "SELECT * FROM t";
                        sql = sql + " WHERE id = ?";
                    }
                }
                """;
        var result = analyze(dir, "VarDao", source);

        assertTrue(result.findings().stream()
                        .anyMatch(f -> f.patternType().equals("STRING_CONCATENATION") && f.variable().equals("sql")),
                "var-typed SQL concatenation must be detected: " + result.findings());
    }

    @Test
    void textBlockSqlKeywordIsRecognized(@TempDir Path dir) throws IOException {
        // Gap fix: containsSqlKeyword only scanned StringLiteralExpr; a
        // Java 17 text block is a sibling AST type (TextBlockLiteralExpr),
        // so a text-block-declared SQL string was never marked SQL-related
        // and its later concatenation was invisible. Also exercises that
        // parsing itself is configured for Java 17 (text blocks parse at all).
        String source = """
                public class TextBlockDao {
                    void run() {
                        String sql = \"""
                                SELECT *
                                FROM t
                                \""";
                        sql = sql + " WHERE id = ?";
                    }
                }
                """;
        var result = analyze(dir, "TextBlockDao", source);

        assertTrue(result.findings().stream()
                        .anyMatch(f -> f.patternType().equals("STRING_CONCATENATION") && f.variable().equals("sql")),
                "text-block-sourced SQL concatenation must be detected: " + result.findings());
    }

    @Test
    void fieldBuilderGrownAcrossTwoMethodsIsDetected(@TempDir Path dir) throws IOException {
        // Gap fix: only local variables were tracked, one method body at a
        // time. A StringBuilder FIELD grown by separate helper methods (a
        // very common legacy DAO shape: init()/appendWhere()/appendOrderBy())
        // was invisible to a per-method-only walk.
        String source = """
                public class FieldBuilderDao {
                    private StringBuilder sb = new StringBuilder();
                    void init() {
                        sb.append("SELECT * FROM t");
                    }
                    void addWhere(String id) {
                        sb.append(" WHERE id = ").append(id);
                    }
                }
                """;
        var result = analyze(dir, "FieldBuilderDao", source);

        assertTrue(result.findings().stream()
                        .anyMatch(f -> f.patternType().equals("BUILDER_APPEND")
                                && f.methodName().equals("addWhere") && f.variable().equals("sb")),
                "append to a SQL-related field from a DIFFERENT method than where the keyword first appeared "
                        + "must be detected: " + result.findings());
    }

    @Test
    void helperMethodReturningSqlThenExecutedElsewhereIsDetected(@TempDir Path dir) throws IOException {
        // Gap fix: a same-class helper that builds and returns SQL, handed
        // straight to a sink by a different method, was invisible - the
        // original tool never followed values across method boundaries.
        String source = """
                import java.sql.Statement;
                public class HelperDao {
                    void run(Statement stmt) throws Exception {
                        stmt.executeQuery(buildSql());
                    }
                    private String buildSql() {
                        String sql = "SELECT * FROM t";
                        sql = sql + " WHERE id = ?";
                        return sql;
                    }
                }
                """;
        var result = analyze(dir, "HelperDao", source);

        assertTrue(result.findings().stream()
                        .anyMatch(f -> f.patternType().equals("DYNAMIC_QUERY_SINK")
                                && f.methodName().equals("run") && f.variable().equals("buildSql()")),
                "sink call whose argument is a same-class SQL-building helper method must be detected: "
                        + result.findings());
    }

    @Test
    void formattedInstanceMethodIsDetected(@TempDir Path dir) throws IOException {
        // Gap fix: only static String.format(...)/String.join(...) were
        // recognized; the more modern "...".formatted(...) instance form
        // (idiomatic alongside text blocks in Java 17) was invisible.
        String source = """
                public class FormattedDao {
                    void run(String table) {
                        String sql = "SELECT * FROM %s".formatted(table);
                    }
                }
                """;
        var result = analyze(dir, "FormattedDao", source);

        assertTrue(result.findings().stream().anyMatch(f -> f.patternType().equals("STRING_FORMATTED")),
                "\"...\".formatted(...) on a SQL-keyword-bearing template must be detected: " + result.findings());
    }

    @Test
    void staticImportedStringFormatIsDetected(@TempDir Path dir) throws IOException {
        // Gap fix: handleStringFormatOrJoin required an explicit `String.`
        // scope; a static-imported bare format(...) call was invisible.
        String source = """
                import static java.lang.String.format;
                public class StaticImportDao {
                    void run(String table) {
                        String sql = format("SELECT * FROM %s", table);
                    }
                }
                """;
        var result = analyze(dir, "StaticImportDao", source);

        assertTrue(result.findings().stream().anyMatch(f -> f.patternType().equals("STRING_FORMAT")),
                "statically-imported format(...) call must be detected: " + result.findings());
    }

    @Test
    void sinkConfidenceReflectsWhetherReceiverLooksLikeDbAccess(@TempDir Path dir) throws IOException {
        // Gap fix: the original tool flagged HIGH confidence for ANY receiver
        // whose method name matched (execute/update/query/...), with zero
        // type or name awareness - a real false-positive source since those
        // names are common outside JDBC/JPA/Hibernate too. Confidence is now
        // downgraded (not dropped) when nothing ties the receiver to a known
        // DB-access type or name.
        String source = """
                public class ReceiverDao {
                    void viaUnknownReceiver(SomeUnrelatedService svc) {
                        String sql = "SELECT * FROM t";
                        sql = sql + " WHERE 1=1";
                        svc.execute(sql);
                    }
                    void viaStatement(java.sql.Statement stmt) throws Exception {
                        String sql = "SELECT * FROM t";
                        sql = sql + " WHERE 1=1";
                        stmt.executeQuery(sql);
                    }
                }
                """;
        var result = analyze(dir, "ReceiverDao", source);

        var unknownReceiverSink = result.findings().stream()
                .filter(f -> f.patternType().equals("DYNAMIC_QUERY_SINK") && f.methodName().equals("viaUnknownReceiver"))
                .findFirst().orElseThrow(() -> new AssertionError("expected a sink finding: " + result.findings()));
        assertEquals(DynamicSqlAnalyzer.Confidence.MEDIUM, unknownReceiverSink.confidence());

        var statementSink = result.findings().stream()
                .filter(f -> f.patternType().equals("DYNAMIC_QUERY_SINK") && f.methodName().equals("viaStatement"))
                .findFirst().orElseThrow(() -> new AssertionError("expected a sink finding: " + result.findings()));
        assertEquals(DynamicSqlAnalyzer.Confidence.HIGH, statementSink.confidence());
    }

    @Test
    void parameterNamedLikeSqlReachingASinkIsDetectedEvenWithoutLocalConcatenation(@TempDir Path dir) throws IOException {
        String source = """
                public class ParamDao {
                    void run(java.sql.Statement stmt, String sql) throws Exception {
                        stmt.executeQuery(sql);
                    }
                }
                """;
        var result = analyze(dir, "ParamDao", source);

        assertTrue(result.findings().stream()
                        .anyMatch(f -> f.patternType().equals("DYNAMIC_QUERY_SINK") && f.variable().equals("sql")
                                && f.confidence() == DynamicSqlAnalyzer.Confidence.HIGH),
                "a String parameter named like a query var, executed directly, must be flagged: " + result.findings());
    }

    @Test
    void resourceBundleSourcedValueIsSurfacedAsUnresolvedNotSilentlyDroppedOrGuessed(@TempDir Path dir) throws IOException {
        // README residual: "MessageFormat, ResourceBundle, DB-lookup chains
        // this tool could not trace" - this must never be silently dropped,
        // and must never be reported as a confirmed resolved finding either
        // (this tool cannot verify the bundle's actual content).
        String source = """
                import java.util.ResourceBundle;
                public class BundleDao {
                    void run(java.sql.Statement stmt, ResourceBundle bundle) throws Exception {
                        String sql = bundle.getString("db.query.byId");
                        stmt.executeQuery(sql);
                    }
                }
                """;
        var result = analyze(dir, "BundleDao", source);

        assertTrue(result.findings().stream().noneMatch(f -> f.patternType().equals("DYNAMIC_QUERY_SINK")),
                "a ResourceBundle-sourced value must not be reported as a confirmed dynamic-SQL sink: " + result.findings());
        assertTrue(result.unresolved().stream()
                        .anyMatch(u -> u.variable().equals("sql") && u.source().equals("ResourceBundle/Properties")),
                "a ResourceBundle-sourced value reaching a sink must be surfaced as unresolved/MANUAL_REVIEW: "
                        + result.unresolved());
    }

    @Test
    void criteriaApiDynamicBuildingIsStillDetected(@TempDir Path dir) throws IOException {
        String source = """
                import jakarta.persistence.criteria.CriteriaBuilder;
                import jakarta.persistence.criteria.Predicate;
                public class CriteriaDao {
                    void run(CriteriaBuilder cb, String id) {
                        Predicate p = cb.conjunction();
                        if (id != null) {
                            p = cb.and(p, cb.equal(cb.parameter(String.class), id));
                        }
                    }
                }
                """;
        var result = analyze(dir, "CriteriaDao", source);

        assertTrue(result.findings().stream().anyMatch(f -> f.patternType().equals("CRITERIA_API_DYNAMIC_QUERY")),
                "structural Criteria API branching must still be detected: " + result.findings());
    }
}
