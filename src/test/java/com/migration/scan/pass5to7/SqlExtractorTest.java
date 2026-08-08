package com.migration.scan.pass5to7;

import com.github.javaparser.StaticJavaParser;
import com.migration.scan.parsing.JavaParserSupport;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;

class SqlExtractorTest {

    private final SqlExtractor extractor = new SqlExtractor();

    @BeforeAll
    static void configureParser() {
        // This test calls StaticJavaParser.parse(...) directly (mirroring
        // what ScanCli does for SQL extraction), so it must configure the
        // shared parser itself rather than relying on some other test class
        // happening to have loaded DaoClassDiscovery first in the same JVM.
        JavaParserSupport.configure();
    }

    @Test
    void detectsOraclePatternsInsideMultiLineTextBlock() {
        // Regression test: without Pattern.DOTALL, matches() against a
        // string literal containing '\n' always failed (SQL_LIKE requires
        // the WHOLE literal to match, and '.' doesn't match newlines by
        // default) - so any SQL written as a Java 17 text block silently
        // skipped Oracle-pattern detection entirely.
        String source = """
                public class OrderDao {
                    String sql = \"""
                        SELECT *
                        FROM orders
                        WHERE ROWNUM <= 10
                        \""";
                }
                """;
        var cu = StaticJavaParser.parse(source);

        var findings = extractor.extractFromCompilationUnit(cu);

        assertEquals(1, findings.size());
        assertTrue(findings.get(0).oraclePatternsFound().contains("ROWNUM"),
                "ROWNUM inside a multi-line text block must still be detected");
    }

    @Test
    void detectsExpandedOraclePatternsNeededForAzureSqlMigration() {
        // Coverage gap: the original 10-pattern table missed several
        // Oracle-only constructs that have no 1:1 T-SQL equivalent and are
        // exactly what a real Oracle -> Azure SQL migration needs flagged.
        String source = """
                public class ReportDao {
                    String sql = "SELECT DECODE(status, 1, 'A', 'B'), SUBSTR(name, 1, 5), INSTR(name, 'x') FROM t";
                }
                """;
        var cu = StaticJavaParser.parse(source);

        var findings = extractor.extractFromCompilationUnit(cu);

        assertEquals(1, findings.size());
        var patterns = findings.get(0).oraclePatternsFound();
        assertTrue(patterns.contains("DECODE"));
        assertTrue(patterns.contains("SUBSTR"));
        assertTrue(patterns.contains("INSTR"));
    }

    @Test
    void detectsLegacyOracleOuterJoinAndPlsqlPackageCalls() {
        String source = """
                public class LegacyDao {
                    String sql = "SELECT a.id FROM a, b WHERE a.id = b.id (+) AND DBMS_LOB.GETLENGTH(a.blob) > 0";
                }
                """;
        var cu = StaticJavaParser.parse(source);

        var findings = extractor.extractFromCompilationUnit(cu);

        assertEquals(1, findings.size());
        var patterns = findings.get(0).oraclePatternsFound();
        assertTrue(patterns.contains("LEGACY_OUTER_JOIN(+)"));
        assertTrue(patterns.contains("PLSQL_PACKAGE_CALL"));
    }
}
