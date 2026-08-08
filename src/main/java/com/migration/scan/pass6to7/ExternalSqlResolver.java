package com.migration.scan.pass6to7;

import com.migration.scan.pass5to7.OraclePatternMatcher;
import org.dom4j.Document;
import org.dom4j.DocumentException;
import org.dom4j.Node;
import org.dom4j.io.SAXReader;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.regex.Pattern;

/**
 * Pass 6 (README "Extension points not yet ported" -
 * pass6to7/ExternalSqlResolver.java, dom4j dependency already in pom.xml for
 * this exact purpose). Finds Oracle-relevant SQL and datasource configuration
 * OUTSIDE Java source.
 *
 * A scan cannot claim to have found "all database patterns" if it only reads
 * Java string literals (SqlExtractor, pass5to7): legacy AND modern stacks
 * alike routinely externalize SQL and connection config into:
 *   - .properties / .yaml / .yml - key/value config, e.g.
 *     `query.findOrders=SELECT * FROM orders WHERE ROWNUM <= 10` or
 *     `spring.datasource.url=jdbc:oracle:thin:@host:1521:orcl`
 *   - .xml - iBatis/MyBatis SqlMap `<select>/<insert>/<update>/<delete>`
 *     element text, Hibernate .hbm.xml `<sql-query>`, and Spring bean XML
 *     `<property name="url" value="jdbc:oracle:..."/>` attributes
 *   - .sql / .bat / .txt - standalone DDL/DML scripts, SQL*Plus-driven batch
 *     files, and connection-string notes, none of which are Java at all
 *
 * Every method here shares OraclePatternMatcher (pass5to7) with SqlExtractor,
 * so a construct added to that table is picked up by both Java and non-Java
 * scanning without duplicating the pattern list.
 */
public final class ExternalSqlResolver {

    private static final Pattern ORACLE_JDBC_URL = Pattern.compile("jdbc:oracle:[A-Za-z0-9:/@_.\\-]*");
    private static final Pattern ORACLE_DRIVER_CLASS = Pattern.compile("oracle\\.jdbc\\.(driver\\.)?OracleDriver");

    public record ExternalFinding(
            String file, String location, String snippet,
            List<String> oraclePatternsFound, boolean isOracleJdbcUrl,
            boolean isOracleDriverClass, String riskLevel) {}

    /** .properties and .yaml/.yml: line-oriented key/value config, scanned line by line. */
    public List<ExternalFinding> scanLineOrientedFile(Path file) throws IOException {
        List<ExternalFinding> findings = new ArrayList<>();
        List<String> lines = Files.readAllLines(file, StandardCharsets.UTF_8);
        for (int i = 0; i < lines.size(); i++) {
            addFindingIfAny(findings, file, "line:" + (i + 1), lines.get(i));
        }
        return findings;
    }

    /**
     * .xml: dom4j XPath over every text() node and every attribute value
     * catches iBatis/MyBatis/Hibernate SQL (element text) and Spring bean
     * datasource config (attribute values) without needing to know in
     * advance which XML dialect a given file is.
     */
    public List<ExternalFinding> scanXmlFile(Path file) throws IOException {
        List<ExternalFinding> findings = new ArrayList<>();
        Document document;
        try {
            document = new SAXReader().read(file.toFile());
        } catch (DocumentException e) {
            System.err.println("WARN: could not parse XML " + file + ": " + e.getMessage());
            return findings;
        }

        for (Object o : document.selectNodes("//text()")) {
            Node node = (Node) o;
            addFindingIfAny(findings, file, "xml-text:" + node.getPath(), node.getText());
        }
        for (Object o : document.selectNodes("//@*")) {
            Node node = (Node) o;
            addFindingIfAny(findings, file, "xml-attr:" + node.getPath(), node.getText());
        }
        return findings;
    }

    private void addFindingIfAny(List<ExternalFinding> findings, Path file, String location, String text) {
        if (text == null || text.isBlank()) return;
        String trimmed = text.trim();

        var matches = OraclePatternMatcher.findMatches(trimmed);
        List<String> oraclePatterns = matches.stream().map(OraclePatternMatcher.Match::label).toList();
        boolean oracleUrl = ORACLE_JDBC_URL.matcher(trimmed).find();
        boolean oracleDriver = ORACLE_DRIVER_CLASS.matcher(trimmed).find();
        if (oraclePatterns.isEmpty() && !oracleUrl && !oracleDriver) return;

        // A live datasource pointing at Oracle is, on its own, exactly as
        // actionable for migration planning as any HIGH-severity SQL
        // construct - it's the connection that needs to move to Azure SQL.
        String risk = (oracleUrl || oracleDriver) ? "HIGH" : OraclePatternMatcher.riskLevel(matches);
        findings.add(new ExternalFinding(
                file.toString(), location, trimmed, oraclePatterns, oracleUrl, oracleDriver, risk));
    }
}
