package com.migration.scan.pass2;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import java.io.IOException;
import java.nio.file.*;
import static org.junit.jupiter.api.Assertions.*;

class BuildDependencyScannerTest {

    private final BuildDependencyScanner scanner = new BuildDependencyScanner();

    @Test
    void detectsOracleJdbcDependencyInPomXml(@TempDir Path dir) throws IOException {
        // Coverage gap: a jar-file-based inventory (JarInventoryScanner)
        // misses projects that declare dependencies through Maven instead of
        // committing jars to WEB-INF/lib - the coordinate itself is the only
        // signal available in that case.
        Path pom = dir.resolve("pom.xml");
        Files.writeString(pom, """
                <project>
                    <dependencies>
                        <dependency>
                            <groupId>com.oracle.database.jdbc</groupId>
                            <artifactId>ojdbc11</artifactId>
                            <version>21.9.0.0</version>
                        </dependency>
                    </dependencies>
                </project>
                """);

        var findings = scanner.scan(pom);

        assertTrue(findings.stream().anyMatch(f -> f.classification().contains("Oracle JDBC driver")));
    }

    @Test
    void detectsHibernateAndMyBatisDependenciesInGradleBuild(@TempDir Path dir) throws IOException {
        Path gradle = dir.resolve("build.gradle");
        Files.writeString(gradle, """
                dependencies {
                    implementation 'org.hibernate:hibernate-core:6.4.0.Final'
                    implementation 'org.mybatis:mybatis:3.5.15'
                }
                """);

        var findings = scanner.scan(gradle);

        assertTrue(findings.stream().anyMatch(f -> f.classification().equals("Hibernate ORM")));
        assertTrue(findings.stream().anyMatch(f -> f.classification().equals("MyBatis")));
    }

    @Test
    void missingBuildFileProducesNoFindingsRatherThanFailing(@TempDir Path dir) throws IOException {
        var findings = scanner.scan(dir.resolve("does-not-exist-pom.xml"));

        assertTrue(findings.isEmpty());
    }

    @Test
    void oneLineDependencyMatchingTwoPatternsIsNotReportedTwice(@TempDir Path dir) throws IOException {
        // Regression test: a compact one-line <dependency> tag containing
        // both "com.oracle.database.jdbc" and "ojdbc11" matched two separate
        // patterns that both resolve to the same classification, producing
        // two identical, redundant findings for one real dependency.
        Path pom = dir.resolve("pom.xml");
        Files.writeString(pom,
                "<dependency><groupId>com.oracle.database.jdbc</groupId><artifactId>ojdbc11</artifactId></dependency>\n");

        var findings = scanner.scan(pom);

        long oracleFindings = findings.stream()
                .filter(f -> f.classification().contains("Oracle JDBC driver"))
                .count();
        assertEquals(1, oracleFindings, "One dependency line must produce one finding, not one per matching pattern");
    }
}
