package com.migration.scan.pass6to7;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import java.io.IOException;
import java.nio.file.*;
import static org.junit.jupiter.api.Assertions.*;

class ExternalSqlResolverTest {

    private final ExternalSqlResolver resolver = new ExternalSqlResolver();

    @Test
    void detectsOracleJdbcUrlInPropertiesFile(@TempDir Path dir) throws IOException {
        // Coverage gap: connection/datasource config in .properties was
        // entirely invisible to the original tool, which only read Java
        // string literals. An Oracle JDBC URL here is exactly the kind of
        // signal that needs to surface for an Oracle -> Azure SQL migration.
        Path props = dir.resolve("application.properties");
        Files.writeString(props, """
                app.name=demo
                spring.datasource.url=jdbc:oracle:thin:@myhost:1521:orcl
                spring.datasource.driver-class-name=oracle.jdbc.OracleDriver
                """);

        var findings = resolver.scanLineOrientedFile(props);

        assertTrue(findings.stream().anyMatch(f -> f.isOracleJdbcUrl()));
        assertTrue(findings.stream().anyMatch(f -> f.isOracleDriverClass()));
    }

    @Test
    void detectsOraclePatternInYamlValue(@TempDir Path dir) throws IOException {
        Path yaml = dir.resolve("application.yml");
        Files.writeString(yaml, """
                queries:
                  findTop: SELECT * FROM orders WHERE ROWNUM <= 10
                """);

        var findings = resolver.scanLineOrientedFile(yaml);

        assertTrue(findings.stream().anyMatch(f -> f.oraclePatternsFound().contains("ROWNUM")));
    }

    @Test
    void detectsSqlEmbeddedInMyBatisSqlMapXml(@TempDir Path dir) throws IOException {
        // Coverage gap: iBatis/MyBatis SqlMap XML carries SQL as element
        // text, invisible to Java-literal-only scanning.
        Path xml = dir.resolve("PolicyMapper.xml");
        Files.writeString(xml, """
                <?xml version="1.0" encoding="UTF-8"?>
                <mapper namespace="Policy">
                    <select id="findTop">SELECT * FROM policy WHERE ROWNUM &lt;= 5</select>
                </mapper>
                """);

        var findings = resolver.scanXmlFile(xml);

        assertTrue(findings.stream().anyMatch(f -> f.oraclePatternsFound().contains("ROWNUM")));
    }

    @Test
    void detectsOracleUrlInSpringBeanXmlAttribute(@TempDir Path dir) throws IOException {
        // Coverage gap: Spring XML bean config carries datasource config as
        // attribute values, not element text - must be checked separately.
        Path xml = dir.resolve("applicationContext.xml");
        Files.writeString(xml, """
                <?xml version="1.0" encoding="UTF-8"?>
                <beans xmlns="http://www.springframework.org/schema/beans">
                    <bean id="dataSource" class="org.apache.commons.dbcp.BasicDataSource">
                        <property name="url" value="jdbc:oracle:thin:@myhost:1521:orcl"/>
                    </bean>
                </beans>
                """);

        var findings = resolver.scanXmlFile(xml);

        assertTrue(findings.stream().anyMatch(f -> f.isOracleJdbcUrl()));
    }

    @Test
    void detectsOraclePatternsInStandaloneSqlFile(@TempDir Path dir) throws IOException {
        Path sql = dir.resolve("migration_v1.sql");
        Files.writeString(sql, """
                CREATE SEQUENCE order_seq;
                SELECT order_seq.NEXTVAL FROM DUAL;
                """);

        var findings = resolver.scanLineOrientedFile(sql);

        assertTrue(findings.stream().anyMatch(f -> f.oraclePatternsFound().contains("SEQUENCE.NEXTVAL")));
        assertTrue(findings.stream().anyMatch(f -> f.oraclePatternsFound().contains("FROM DUAL")));
    }

    @Test
    void plainConfigWithNoOracleSignalProducesNoFindings(@TempDir Path dir) throws IOException {
        Path props = dir.resolve("app.properties");
        Files.writeString(props, "app.name=demo\nserver.port=8080\n");

        var findings = resolver.scanLineOrientedFile(props);

        assertTrue(findings.isEmpty(), "A file with no Oracle-relevant content must not produce noise findings");
    }
}
