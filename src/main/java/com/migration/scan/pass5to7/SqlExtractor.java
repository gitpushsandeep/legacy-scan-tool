package com.migration.scan.pass5to7;

import com.github.javaparser.ast.Node;
import com.github.javaparser.ast.CompilationUnit;
import com.github.javaparser.ast.body.ClassOrInterfaceDeclaration;
import com.github.javaparser.ast.expr.StringLiteralExpr;
import com.github.javaparser.ast.expr.TextBlockLiteralExpr;
import java.util.*;
import java.util.regex.Pattern;

/**
 * Pass 5, inline-SQL half. String-literal
 * extraction + Oracle pattern matching is regex-on-known-tokens - there is
 * no reasoning step here an LLM does better than a compiled pattern list.
 * The pattern table itself now lives in OraclePatternMatcher, shared with
 * ExternalSqlResolver (pass6to7) so non-Java files (properties/yaml/xml/sql)
 * are checked against the exact same Oracle-construct list as Java source.
 *
 * FIXES (post-review):
 *   1. SQL_LIKE originally had no DOTALL flag. `.matches()` requires the
 *      WHOLE input to match, and without DOTALL, `.` never matches `\n` - so
 *      any SQL string containing a newline failed to match at all and
 *      silently skipped Oracle-pattern detection entirely. This project
 *      targets Java 17 (see pom.xml), where multi-line SQL is routinely
 *      written as a text block (`"""..."""`), making this the common case,
 *      not an edge case.
 *   2. That DOTALL fix alone was not enough: JavaParser represents a text
 *      block as TextBlockLiteralExpr, a sibling of StringLiteralExpr (both
 *      extend LiteralStringValueExpr) rather than a subclass of it. Scanning
 *      only cu.findAll(StringLiteralExpr.class) - as this class originally
 *      did - never visits text-block nodes at all, regardless of what the
 *      regex accepts. Now scans both node types.
 *   3. extractFromCompilationUnit() scans literals anywhere in a whole file,
 *      but DaoClassDiscovery needs per-class findings so a class with SQL
 *      but no recognized DB-access pattern can still surface in the manifest
 *      (see DaoClassDiscovery FIX #4) without the SQL of unrelated classes
 *      in the same file leaking in. extractFromClassMembers() scans only a
 *      single class's own fields/constructors/methods - the same
 *      direct-member scoping already used in DaoClassDiscovery.classify() -
 *      so nested/sibling classes are not double-attributed.
 */
public final class SqlExtractor {

    private static final Pattern SQL_LIKE =
            Pattern.compile("(?i)^\\s*(SELECT|INSERT|UPDATE|DELETE|MERGE)\\b.*", Pattern.DOTALL);

    public record SqlFinding(String sqlText, List<String> oraclePatternsFound, String riskLevel) {}

    public List<SqlFinding> extractFromCompilationUnit(CompilationUnit cu) {
        List<SqlFinding> findings = new ArrayList<>();
        for (StringLiteralExpr literal : cu.findAll(StringLiteralExpr.class)) {
            addIfSqlLike(literal.asString(), findings);
        }
        for (TextBlockLiteralExpr literal : cu.findAll(TextBlockLiteralExpr.class)) {
            addIfSqlLike(literal.asString(), findings);
        }
        return findings;
    }

    /** Scoped to cls's own direct fields/constructors/methods - see FIX #3 above. */
    public List<SqlFinding> extractFromClassMembers(ClassOrInterfaceDeclaration cls) {
        List<SqlFinding> findings = new ArrayList<>();
        // Iterated as three separate concrete-typed loops rather than
        // unified into a Stream<Node> - javac chokes (a known issue with
        // JavaParser's self-bounded BodyDeclaration<T> generic hierarchy)
        // when FieldDeclaration/ConstructorDeclaration/MethodDeclaration are
        // combined into one wildcard-capturing stream via Node.class::cast.
        for (var field : cls.getFields()) {
            collectSqlLiterals(field, findings);
        }
        for (var ctor : cls.getConstructors()) {
            collectSqlLiterals(ctor, findings);
        }
        for (var method : cls.getMethods()) {
            collectSqlLiterals(method, findings);
        }
        return findings;
    }

    private void collectSqlLiterals(Node member, List<SqlFinding> findings) {
        member.findAll(StringLiteralExpr.class).forEach(l -> addIfSqlLike(l.asString(), findings));
        member.findAll(TextBlockLiteralExpr.class).forEach(l -> addIfSqlLike(l.asString(), findings));
    }

    private void addIfSqlLike(String value, List<SqlFinding> findings) {
        if (!SQL_LIKE.matcher(value).matches()) return;
        var matches = OraclePatternMatcher.findMatches(value);
        List<String> labels = matches.stream().map(OraclePatternMatcher.Match::label).toList();
        findings.add(new SqlFinding(value, labels, OraclePatternMatcher.riskLevel(matches)));
    }
}
