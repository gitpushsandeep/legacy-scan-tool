package com.migration.scan.pass15;

import com.github.javaparser.ast.Node;
import com.github.javaparser.ast.body.MethodDeclaration;
import com.github.javaparser.ast.expr.StringLiteralExpr;
import com.github.javaparser.ast.expr.TextBlockLiteralExpr;
import com.github.javaparser.ast.stmt.CatchClause;
import com.github.javaparser.ast.stmt.IfStmt;
import com.github.javaparser.ast.stmt.ReturnStmt;
import com.migration.scan.pass5to7.OraclePatternMatcher;

import java.util.ArrayList;
import java.util.List;

/**
 * Pass 15 (README "Extension points not yet ported" - "if/null-check/catch/
 * else control-flow extraction per method (JavaParser's
 * MethodDeclaration.getBody() visitor)").
 *
 * Also closes Pass 7 ("conditional-branch SQL" - the half of external SQL
 * resolution left unported alongside Pass 6/ExternalSqlResolver): each
 * extracted branch is checked for Oracle-pattern SQL literals within ITS OWN
 * sub-tree (e.g. only the if-block's body, not the whole method), so
 * BranchInfo.oracleSpecific answers "does taking THIS branch execute
 * Oracle-specific SQL" rather than just "does this method contain SQL
 * somewhere" - the distinction Pass 7 exists to make.
 */
public final class BranchDecomposer {

    public record BranchInfo(String type, String description, boolean oracleSpecific) {}

    public List<BranchInfo> decompose(MethodDeclaration method) {
        List<BranchInfo> branches = new ArrayList<>();
        if (method.getBody().isEmpty()) return branches;
        var body = method.getBody().get();

        for (IfStmt ifStmt : body.findAll(IfStmt.class)) {
            String condition = ifStmt.getCondition().toString();
            boolean isNullCheck = condition.contains("== null") || condition.contains("!= null");
            branches.add(new BranchInfo(
                    isNullCheck ? "null_check" : "if_condition",
                    condition,
                    containsOraclePattern(ifStmt.getThenStmt())));

            ifStmt.getElseStmt().ifPresent(elseStmt -> branches.add(new BranchInfo(
                    "else_branch", "else of: " + condition, containsOraclePattern(elseStmt))));
        }

        for (CatchClause catchClause : body.findAll(CatchClause.class)) {
            branches.add(new BranchInfo(
                    "catch_block",
                    catchClause.getParameter().getType().asString(),
                    containsOraclePattern(catchClause.getBody())));
        }

        for (ReturnStmt returnStmt : body.findAll(ReturnStmt.class)) {
            returnStmt.getExpression().ifPresent(expr -> {
                String text = expr.toString();
                if (text.equals("null") || text.contains("emptyList") || text.contains("emptyMap")
                        || text.contains("emptySet") || text.contains("Collections.EMPTY")) {
                    branches.add(new BranchInfo("empty_result", text, false));
                }
            });
        }

        return branches;
    }

    private boolean containsOraclePattern(Node node) {
        for (StringLiteralExpr lit : node.findAll(StringLiteralExpr.class)) {
            if (!OraclePatternMatcher.findPatterns(lit.asString()).isEmpty()) return true;
        }
        for (TextBlockLiteralExpr lit : node.findAll(TextBlockLiteralExpr.class)) {
            if (!OraclePatternMatcher.findPatterns(lit.asString()).isEmpty()) return true;
        }
        return false;
    }
}
