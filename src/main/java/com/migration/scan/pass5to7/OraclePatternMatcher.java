package com.migration.scan.pass5to7;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Oracle-specific SQL/PL-SQL token table, shared by every extraction pass:
 * Java string/text-block literals (SqlExtractor) and non-Java text/config/XML
 * files (ExternalSqlResolver). One shared table means adding a new Oracle
 * construct to detect is a single-place change picked up by both.
 *
 * The list intentionally goes beyond the original 10-pattern set to match
 * what an actual Oracle -> Azure SQL migration needs flagged:
 * DECODE/SUBSTR/INSTR/LISTAGG have no 1:1 T-SQL equivalent, MINUS and the
 * legacy (+) outer-join syntax
 * require query rewrites, ROWID has no T-SQL analog, and DBMS_ or UTL_
 * package calls are PL/SQL-only and always need a manual rewrite.
 *
 * FIX (post-review): riskLevel() used to be pure count-based (>=2 matches ->
 * HIGH, else MEDIUM), which meant a single DBMS_LOB call - a guaranteed
 * manual PL/SQL rewrite with no deterministic replacement - scored the same
 * MEDIUM as a single SYSDATE occurrence, a near-mechanical GETDATE() rename.
 * Every pattern now carries its own Severity, assigned by how mechanical the
 * eventual Azure SQL rewrite is:
 *   HIGH   - no 1:1 T-SQL equivalent, or a correctness-critical rewrite
 *            (CONNECT BY/START WITH, DECODE, LISTAGG, the legacy (+) outer
 *            join, ROWID, RETURNING INTO, DBMS_/UTL_ package calls, regex
 *            functions, SEQUENCE.CURRVAL - T-SQL sequences have no per-
 *            session "last value" concept at all)
 *   MEDIUM - a real but well-understood rewrite (ROWNUM pagination, TO_DATE/
 *            TO_CHAR format strings, SUBSTR/INSTR argument-order and null-
 *            handling differences, SEQUENCE.NEXTVAL syntax, MERGE...USING,
 *            MINUS -> EXCEPT)
 *   LOW    - effectively a rename or removal (NVL -> ISNULL/COALESCE,
 *            SYSDATE -> GETDATE(), TO_NUMBER -> CAST, FROM DUAL -> delete)
 * A single HIGH-severity match now always scores HIGH regardless of count.
 */
public final class OraclePatternMatcher {

    public enum Severity { LOW, MEDIUM, HIGH }

    public record Match(String label, Severity severity) {}

    private static final Map<Pattern, Match> ORACLE_PATTERNS = new LinkedHashMap<>();
    static {
        put("(?i)\\bROWNUM\\b", "ROWNUM", Severity.MEDIUM);
        put("(?i)\\bNVL\\s*\\(", "NVL", Severity.LOW);
        put("(?i)\\bSYSDATE\\b", "SYSDATE", Severity.LOW);
        put("(?i)\\bTO_DATE\\s*\\(", "TO_DATE", Severity.MEDIUM);
        put("(?i)\\bTO_CHAR\\s*\\(", "TO_CHAR", Severity.MEDIUM);
        put("(?i)\\bTO_NUMBER\\s*\\(", "TO_NUMBER", Severity.LOW);
        put("(?i)\\.NEXTVAL\\b", "SEQUENCE.NEXTVAL", Severity.MEDIUM);
        put("(?i)\\.CURRVAL\\b", "SEQUENCE.CURRVAL", Severity.HIGH);
        put("(?i)\\bCONNECT\\s+BY\\b", "CONNECT BY", Severity.HIGH);
        put("(?i)\\bSTART\\s+WITH\\b", "START WITH", Severity.HIGH);
        put("(?i)\\bMERGE\\b.*\\bUSING\\b", "MERGE...USING", Severity.MEDIUM);
        put("(?i)\\bRETURNING\\s+INTO\\b", "RETURNING INTO", Severity.HIGH);
        put("(?i)\\bFROM\\s+DUAL\\b", "FROM DUAL", Severity.LOW);
        put("(?i)\\bDECODE\\s*\\(", "DECODE", Severity.HIGH);
        put("(?i)\\bSUBSTR\\s*\\(", "SUBSTR", Severity.MEDIUM);
        put("(?i)\\bINSTR\\s*\\(", "INSTR", Severity.MEDIUM);
        put("(?i)\\bLISTAGG\\s*\\(", "LISTAGG", Severity.HIGH);
        put("(?i)\\bMINUS\\b", "MINUS", Severity.MEDIUM);
        put("\\(\\s*\\+\\s*\\)", "LEGACY_OUTER_JOIN(+)", Severity.HIGH);
        put("(?i)\\bROWID\\b", "ROWID", Severity.HIGH);
        put("(?i)\\b(DBMS|UTL)_[A-Z0-9_]+", "PLSQL_PACKAGE_CALL", Severity.HIGH);
        put("(?i)\\bREGEXP_(LIKE|SUBSTR|REPLACE|INSTR|COUNT)\\s*\\(", "REGEXP_FUNCTION", Severity.HIGH);
    }

    private static void put(String regex, String label, Severity severity) {
        ORACLE_PATTERNS.put(Pattern.compile(regex), new Match(label, severity));
    }

    private OraclePatternMatcher() {}

    public static List<Match> findMatches(String text) {
        List<Match> matched = new ArrayList<>();
        for (var entry : ORACLE_PATTERNS.entrySet()) {
            Matcher m = entry.getKey().matcher(text);
            if (m.find()) matched.add(entry.getValue());
        }
        return matched;
    }

    /** Convenience for callers that only need the labels (existing SqlFinding.oraclePatternsFound contract). */
    public static List<String> findPatterns(String text) {
        return findMatches(text).stream().map(Match::label).toList();
    }

    public static String riskLevel(List<Match> matched) {
        if (matched.isEmpty()) return "CLEAN";
        if (matched.stream().anyMatch(m -> m.severity() == Severity.HIGH)) return "HIGH";
        if (matched.size() >= 2 || matched.stream().anyMatch(m -> m.severity() == Severity.MEDIUM)) return "MEDIUM";
        return "LOW";
    }
}
