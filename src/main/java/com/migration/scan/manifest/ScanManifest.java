package com.migration.scan.manifest;

import com.fasterxml.jackson.annotation.JsonInclude;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Root object for scan-manifest.json.
 *
 * Every field here is one this tool derives deterministically; none of it
 * requires an LLM to reason its way to the answer.
 */
public class ScanManifest {

    public String generated;                 // ISO-8601 timestamp
    public String generatedBy = "legacy-scan-tool-deterministic";
    public String repoHash;                  // = sourceFingerprint, kept for backward-compat naming
    public String sourceFingerprint;         // SHA-256 over sorted source paths + sizes + mtimes

    public int scannedFileCount;
    public String complexityTier;            // "simple" | "moderate" | "complex"
    public List<String> tierDrivers = new ArrayList<>();
    public List<String> recommendedModuleLoad = new ArrayList<>();

    public List<DaoClass> daoClasses = new ArrayList<>();
    public List<ExcludedClass> excludedClasses = new ArrayList<>();

    public SchemaMap schemaMap;
    public List<CrossSchemaDao> crossSchemaDaos = new ArrayList<>();

    public List<ProprietaryDataManagerBean> proprietaryDatamanagerBeans = new ArrayList<>();
    public List<AsfPageBean> asfPageBeans = new ArrayList<>();
    public List<PciDbExcluded> pciDbExcluded = new ArrayList<>();
    public boolean pciDbDetected;
    public String pciDbIdentifierMatched;
    public String pciDbWarning; // set only when a second Oracle datasource is found with no declared identifiers

    public List<UnknownDbAccess> unknownDbAccess = new ArrayList<>();

    // Pass 12: dynamic SQL/JPQL/HQL construction (StringBuilder concatenation,
    // String.format/formatted/join, MessageFormat, JPA Criteria/Specification
    // building) that SqlExtractor (Pass 5) cannot see, since it only scans
    // whole string literals. See DynamicSqlAnalyzer.
    public List<DynamicSqlFinding> dynamicSqlFindings = new ArrayList<>();
    // Values that reach a query sink but originate from a ResourceBundle/
    // Properties lookup this tool cannot verify statically - flagged for
    // MANUAL_REVIEW rather than guessed at, same policy as unknownDbAccess[].
    public List<UnresolvedDynamicSql> unresolvedDynamicSql = new ArrayList<>();

    // Pass 6: SQL/Oracle patterns and datasource config found outside Java
    // source - .properties/.yaml/.yml key-value config, .xml (SqlMap/hbm.xml/
    // Spring bean config), and standalone .sql/.bat/.txt files.
    public List<ExternalFinding> externalSqlFindings = new ArrayList<>();

    // Pass 2: DB-related dependency coordinates declared in pom.xml/
    // build.gradle/build.xml/ivy.xml - complements jarFindings (physical
    // WEB-INF/lib jars) for projects that declare dependencies rather than
    // (or in addition to) committing jars.
    public List<DependencyFinding> dependencyFindings = new ArrayList<>();

    @JsonInclude(JsonInclude.Include.NON_NULL)
    public List<TableSchema> tableSchema; // populated by MCP introspection pass, kept null until that step runs

    // ---- nested types -------------------------------------------------

    public static class DaoClass {
        public String className;
        public String file;
        public String pattern;           // JdbcTemplate | ibatis | Hibernate | RecordEx | ...
        public List<String> oraclePatterns = new ArrayList<>();
        public List<Method> methods = new ArrayList<>();
        public int methodCount;
        public int maxBranchCount;
        public List<String> sqlLocations = new ArrayList<>();
        public boolean included = true;
        // Pass 11: up to 3 levels of superclass, resolved only as far as the
        // scanned source tree actually contains each superclass - see
        // HierarchyWalker for why this stops rather than guessing at a
        // library/JDK supertype.
        public List<String> extendsChain = new ArrayList<>();
    }

    public static class Method {
        public String name;
        public List<String> paramTypes = new ArrayList<>();
        public String returnType;
        public int branchCount;
        public List<Branch> branches = new ArrayList<>();
        public String branchCoverage; // "unavailable" if source absent (bytecode-only)
    }

    public static class Branch {
        public String type;          // if_condition | null_check | empty_result | catch_block | else_branch
        public String description;
        public boolean oracleSpecific;
    }

    public static class ExcludedClass {
        public String className;
        public String reason;
        public String action;
    }

    public static class SchemaMap {
        public String appSchema;
        public String commonSchema;
        public Map<String, String> tables = new LinkedHashMap<>();
    }

    public static class CrossSchemaDao {
        public String className;
        public List<String> crossSchemaTables = new ArrayList<>();
        public boolean requiresDualConnection;
    }

    public static class ProprietaryDataManagerBean {
        public String className;
        public String file;
        public String extendsClass;
        public String tableName;
        public List<String> columns = new ArrayList<>();
        public List<String> types = new ArrayList<>();
        public List<String> timestampColumns = new ArrayList<>();
        public String pattern = "PROPRIETARY_DATAMANAGER";
        public boolean phaseBFailureExpected;
        public String phaseBFailureReason;
        public List<String> hierarchyPath = new ArrayList<>(); // Pass 11
    }

    public static class AsfPageBean {
        public String className;
        public String file;
        public String method;
        public String visibility;
        public String sql;
        public String targetBean;
        public boolean isSequence;
        public List<String> oraclePatterns = new ArrayList<>();
        public String testStrategy;
    }

    public static class PciDbExcluded {
        public String className;
        public String file;
        public String pciConnection;
        public List<String> excludedMethods = new ArrayList<>();
        public List<String> inScopeMethods = new ArrayList<>();
        public String note;
    }

    public static class UnknownDbAccess {
        public String jar;
        public String classMethod;
        public String reason = "DB access via unrecognized pattern";
        public String action = "MANUAL_REVIEW - human must classify before test generation";
    }

    public static class DynamicSqlFinding {
        public String file;
        public String className;
        public String methodName;
        public int line;
        public String variable;
        public String patternType;   // STRING_CONCATENATION | BUILDER_APPEND | STRING_FORMAT | STRING_FORMATTED
                                      // | STRING_JOIN | MESSAGE_FORMAT | DYNAMIC_QUERY_SINK | CRITERIA_API_DYNAMIC_QUERY
        public String confidence;    // HIGH | MEDIUM | LOW
        public String snippet;
    }

    public static class UnresolvedDynamicSql {
        public String file;
        public String className;
        public String methodName;
        public int line;
        public String variable;
        public String source;        // e.g. "ResourceBundle/Properties"
        public String snippet;
        public String reason = "Value reaches a query sink but originates from an externally-resolved "
                + "lookup - cannot verify SQL content or dynamic construction deterministically.";
        public String action = "MANUAL_REVIEW - needs LLM-assisted or human resolution, per Pass 12 residual policy";
    }

    public static class ExternalFinding {
        public String file;
        public String location;      // "line:42", "xml-text:/sqlMap/select[1]", "xml-attr:/beans/bean/property/@value"
        public String snippet;
        public List<String> oraclePatterns = new ArrayList<>();
        public boolean isOracleJdbcUrl;
        public boolean isOracleDriverClass;
        public String riskLevel;
    }

    public static class DependencyFinding {
        public String buildFile;
        public String location;      // "line:17"
        public String matchedText;
        public String classification;
    }

    public static class TableSchema {
        public String table;
        public String schema;
        public String schemaType;
        public List<String> primaryKey = new ArrayList<>();
        public List<Column> columns = new ArrayList<>();
        public boolean oracleEmptyStringIsNull;
    }

    public static class Column {
        public String name;
        public String type;
        public Integer length;
        public boolean nullable;
    }
}
