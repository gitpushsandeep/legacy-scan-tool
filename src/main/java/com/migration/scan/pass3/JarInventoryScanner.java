package com.migration.scan.pass3;

import java.io.IOException;
import java.nio.file.*;
import java.util.*;
import java.util.regex.Pattern;
import java.util.stream.Collectors;

/** Pass 3. Directory listing + regex on filenames. */
public final class JarInventoryScanner {

    private static final Map<Pattern, String> KNOWN_JAR_PATTERNS = new LinkedHashMap<>();
    static {
        KNOWN_JAR_PATTERNS.put(Pattern.compile("^spring-.*\\.jar$"), "Spring Framework");
        KNOWN_JAR_PATTERNS.put(Pattern.compile("^struts-.*\\.jar$"), "Struts");
        KNOWN_JAR_PATTERNS.put(Pattern.compile("^hibernate-core-.*\\.jar$"), "Hibernate");
        KNOWN_JAR_PATTERNS.put(Pattern.compile("^ibatis-.*\\.jar$"), "iBatis 2.x");
        KNOWN_JAR_PATTERNS.put(Pattern.compile("^mybatis-spring-.*\\.jar$"), "MyBatis-Spring integration");
        KNOWN_JAR_PATTERNS.put(Pattern.compile("^mybatis-.*\\.jar$"), "MyBatis 3.x");
        KNOWN_JAR_PATTERNS.put(Pattern.compile("^jooq-.*\\.jar$"), "jOOQ");
        KNOWN_JAR_PATTERNS.put(Pattern.compile("^(javax\\.persistence|jakarta\\.persistence)-api.*\\.jar$"), "JPA API");
        KNOWN_JAR_PATTERNS.put(Pattern.compile("^spring-data-jpa-.*\\.jar$"), "Spring Data JPA");
        KNOWN_JAR_PATTERNS.put(Pattern.compile("^ojdbc.*\\.jar$"), "Oracle JDBC driver (must be replaced)");
        KNOWN_JAR_PATTERNS.put(Pattern.compile("^mssql-jdbc.*\\.jar$"), "Azure SQL / SQL Server JDBC driver (migration target)");
        KNOWN_JAR_PATTERNS.put(Pattern.compile("^commons-dbcp.*\\.jar$"), "Connection pool config");
        KNOWN_JAR_PATTERNS.put(Pattern.compile("^c3p0-.*\\.jar$"), "C3P0 pool config");
        KNOWN_JAR_PATTERNS.put(Pattern.compile("^HikariCP-.*\\.jar$"), "HikariCP connection pool");
    }

    public record JarFinding(String fileName, String classification) {}

    public List<JarFinding> scan(Path webInfLib) throws IOException {
        if (!Files.isDirectory(webInfLib)) return List.of();
        try (var stream = Files.list(webInfLib)) {
            return stream
                    .filter(p -> p.toString().endsWith(".jar"))
                    .map(p -> p.getFileName().toString())
                    .map(this::classify)
                    .sorted(Comparator.comparing(JarFinding::fileName))
                    .collect(Collectors.toList());
        }
    }

    private JarFinding classify(String fileName) {
        for (var entry : KNOWN_JAR_PATTERNS.entrySet()) {
            if (entry.getKey().matcher(fileName).matches()) {
                return new JarFinding(fileName, entry.getValue());
            }
        }
        return new JarFinding(fileName, "UNCLASSIFIED");
    }
}
