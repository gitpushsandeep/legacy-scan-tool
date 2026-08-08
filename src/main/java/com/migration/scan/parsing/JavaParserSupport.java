package com.migration.scan.parsing;

import com.github.javaparser.ParserConfiguration;
import com.github.javaparser.StaticJavaParser;

/**
 * StaticJavaParser holds a single process-wide ParserConfiguration, and its
 * default language level is JAVA_11. JAVA_11 rejects text blocks (Java 15+),
 * which is exactly the multi-line-SQL style SqlExtractor's DOTALL fix exists
 * to handle - pom.xml targets Java 17. Without this, StaticJavaParser.parse()
 * throws ParseProblemException on any DAO file containing a text block, the
 * exception is caught and logged as a WARN by the caller, and the whole file
 * silently drops out of the scan (not just the offending literal).
 *
 * Every call site that invokes StaticJavaParser.parse(...) must call
 * configure() first. It is idempotent (backed by a static initializer) and
 * safe to call any number of times from any number of places.
 */
public final class JavaParserSupport {

    static {
        StaticJavaParser.getParserConfiguration()
                .setLanguageLevel(ParserConfiguration.LanguageLevel.JAVA_17);
    }

    private JavaParserSupport() {}

    /** Forces the static initializer above to have run. */
    public static void configure() {}
}
