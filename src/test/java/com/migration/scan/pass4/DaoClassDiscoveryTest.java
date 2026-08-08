package com.migration.scan.pass4;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import java.io.IOException;
import java.nio.file.*;
import static org.junit.jupiter.api.Assertions.*;

class DaoClassDiscoveryTest {

    private final DaoClassDiscovery discovery = new DaoClassDiscovery();

    @Test
    void findsAllDaoClassesInASingleFile_notJustTheFirst(@TempDir Path dir) throws IOException {
        // Regression test: the original parseFile() returned inside the
        // loop on the first DAO-pattern match, silently dropping any
        // additional DAO classes declared in the same .java file.
        String source = """
                import org.springframework.jdbc.core.JdbcTemplate;
                public class TwoDaosInOneFile {
                    static class FirstDao {
                        private JdbcTemplate jdbcTemplate;
                        public void find() { jdbcTemplate.query("SELECT 1", null); }
                    }
                    static class SecondDao {
                        private JdbcTemplate jdbcTemplate;
                        public void save() { jdbcTemplate.update("INSERT INTO t VALUES (1)"); }
                    }
                }
                """;
        Files.writeString(dir.resolve("TwoDaosInOneFile.java"), source);

        var result = discovery.discover(dir);

        assertEquals(2, result.daoCandidates().size(),
                "Both DAO classes in the file must be discovered, not just the first");
        assertTrue(result.daoCandidates().stream().anyMatch(d -> d.className().equals("FirstDao")));
        assertTrue(result.daoCandidates().stream().anyMatch(d -> d.className().equals("SecondDao")));
    }

    @Test
    void anonymousRowMapperMethodsAreNotCountedAsDaoMethods(@TempDir Path dir) throws IOException {
        // Regression test: cls.findAll(MethodDeclaration.class) walks the
        // entire subtree including method bodies, so an inline anonymous
        // RowMapper's mapRow() was counted as one of the DAO's own methods -
        // inflating method_count and, downstream, the complexity tier.
        String source = """
                import org.springframework.jdbc.core.JdbcTemplate;
                import org.springframework.jdbc.core.RowMapper;
                public class PolicyDao {
                    private JdbcTemplate jdbcTemplate;
                    public Object findById(Long id) {
                        return jdbcTemplate.queryForObject("SELECT 1", new RowMapper<Object>() {
                            public Object mapRow(java.sql.ResultSet rs, int rowNum) { return null; }
                        });
                    }
                }
                """;
        Files.writeString(dir.resolve("PolicyDao.java"), source);

        var result = discovery.discover(dir);

        assertEquals(1, result.daoCandidates().size());
        var dao = result.daoCandidates().get(0);
        assertEquals(1, dao.methods().size(),
                "Only findById should count; the anonymous RowMapper's mapRow() must be excluded");
        assertEquals("findById", dao.methods().get(0).name());
    }

    @Test
    void totalJavaFilesScannedCountsAllFilesNotJustDaoMatches(@TempDir Path dir) throws IOException {
        Files.writeString(dir.resolve("NotADao.java"), "public class NotADao {}");
        Files.writeString(dir.resolve("SomeDao.java"), """
                import org.springframework.jdbc.core.JdbcTemplate;
                public class SomeDao {
                    private JdbcTemplate jdbcTemplate;
                    public void find() { jdbcTemplate.query("SELECT 1", null); }
                }
                """);

        var result = discovery.discover(dir);

        assertEquals(2, result.totalJavaFilesScanned(), "Both files were scanned, even though only one contains a DAO");
        assertEquals(1, result.daoCandidates().size());
    }

    @Test
    void detectsPlainJpaEntityManagerAccess(@TempDir Path dir) throws IOException {
        // Coverage gap: plain JPA/Hibernate via EntityManager is the ORM
        // access style used by Java EE/Jakarta EE, plain Spring, and Quarkus
        // alike - independent of Spring Boot - and was not recognized at all.
        Files.writeString(dir.resolve("OrderRepositoryImpl.java"), """
                import jakarta.persistence.EntityManager;
                import jakarta.persistence.PersistenceContext;
                public class OrderRepositoryImpl {
                    @PersistenceContext
                    private EntityManager em;
                    public Object findOrder(long id) {
                        return em.createNativeQuery("SELECT * FROM orders WHERE ROWNUM <= 1").getSingleResult();
                    }
                }
                """);

        var result = discovery.discover(dir);

        assertEquals(1, result.daoCandidates().size());
        assertEquals(DaoClassDiscovery.DaoPattern.JPA_ENTITY_MANAGER, result.daoCandidates().get(0).pattern());
    }

    @Test
    void detectsSpringDataRepositoryInterfaceAndItsNativeQuerySql(@TempDir Path dir) throws IOException {
        // Coverage gap: Spring Data repository interfaces write no DB-access
        // code at all - SQL lives in @Query(nativeQuery = true) - and this
        // interface has no field, no @Mapper annotation, nothing the old
        // classify() looked at, so it was silently invisible end to end.
        Files.writeString(dir.resolve("OrderRepository.java"), """
                import org.springframework.data.jpa.repository.JpaRepository;
                import org.springframework.data.jpa.repository.Query;
                public interface OrderRepository extends JpaRepository<Object, Long> {
                    @Query(nativeQuery = true, value = "SELECT * FROM orders WHERE ROWNUM <= 10")
                    Object findTopOrder();
                }
                """);

        var result = discovery.discover(dir);

        assertEquals(1, result.daoCandidates().size());
        var dao = result.daoCandidates().get(0);
        assertEquals(DaoClassDiscovery.DaoPattern.SPRING_DATA_REPOSITORY, dao.pattern());
        assertTrue(dao.sqlFindings().stream().anyMatch(f -> f.oraclePatternsFound().contains("ROWNUM")),
                "The native SQL embedded in @Query must be picked up, not just the pattern classification");
    }

    @Test
    void detectsMyBatisMapperInterfaceWithoutMapperAnnotation(@TempDir Path dir) throws IOException {
        // Coverage gap: mapper interfaces registered via MapperScannerConfigurer
        // instead of @Mapper have no field and no type-level annotation - the
        // only signal is @Select/@Insert/@Update/@Delete on the methods, which
        // is also where the SQL lives.
        Files.writeString(dir.resolve("PolicyMapper.java"), """
                import org.apache.ibatis.annotations.Select;
                public interface PolicyMapper {
                    @Select("SELECT * FROM policy WHERE ROWNUM <= 5")
                    Object findTopPolicy();
                }
                """);

        var result = discovery.discover(dir);

        assertEquals(1, result.daoCandidates().size());
        assertEquals(DaoClassDiscovery.DaoPattern.MYBATIS, result.daoCandidates().get(0).pattern());
    }

    @Test
    void keepsClassWithEmbeddedSqlEvenWhenNoKnownDbFrameworkPatternMatches(@TempDir Path dir) throws IOException {
        // Coverage gap: a class with genuine embedded SQL but no recognized
        // DB-access framework pattern used to be dropped entirely by
        // `pattern == UNKNOWN -> continue`. It must now surface tagged
        // UNKNOWN so a human/LLM knows to manually classify the framework -
        // "flag, never guess" - instead of the SQL vanishing from the scan.
        Files.writeString(dir.resolve("QueryHelper.java"), """
                public class QueryHelper {
                    public String buildQuery() {
                        return "SELECT * FROM legacy_table WHERE ROWNUM <= 10";
                    }
                }
                """);

        var result = discovery.discover(dir);

        assertEquals(1, result.daoCandidates().size());
        var dao = result.daoCandidates().get(0);
        assertEquals(DaoClassDiscovery.DaoPattern.UNKNOWN, dao.pattern());
        assertTrue(dao.sqlFindings().stream().anyMatch(f -> f.oraclePatternsFound().contains("ROWNUM")));
    }
}
