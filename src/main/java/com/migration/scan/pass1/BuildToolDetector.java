package com.migration.scan.pass1;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** Pass 1. Pure file-presence + regex extraction. */
public final class BuildToolDetector {

    public enum BuildTool { MAVEN, ANT, GRADLE, NONE }

    public record Result(BuildTool tool, String javaVersion, Path buildFile) {}

    private static final Pattern MAVEN_JAVA_VERSION =
            Pattern.compile("<maven\\.compiler\\.(?:target|source)>\\s*([0-9.]+)\\s*</maven\\.compiler\\.(?:target|source)>");
    private static final Pattern ANT_JAVAC_TARGET =
            Pattern.compile("<javac[^>]*\\btarget\\s*=\\s*\"([0-9.]+)\"");

    public Result detect(Path projectRoot) throws IOException {
        Path pom = projectRoot.resolve("pom.xml");
        if (Files.isRegularFile(pom)) {
            String content = Files.readString(pom);
            Matcher m = MAVEN_JAVA_VERSION.matcher(content);
            String version = m.find() ? m.group(1) : null;
            return new Result(BuildTool.MAVEN, version, pom);
        }

        Path buildXml = projectRoot.resolve("build.xml");
        if (Files.isRegularFile(buildXml)) {
            String content = Files.readString(buildXml);
            Matcher m = ANT_JAVAC_TARGET.matcher(content);
            String version = m.find() ? m.group(1) : null;
            return new Result(BuildTool.ANT, version, buildXml);
        }

        Path buildGradle = projectRoot.resolve("build.gradle");
        if (Files.isRegularFile(buildGradle)) {
            return new Result(BuildTool.GRADLE, null, buildGradle);
        }

        // Fallback: scan WEB-INF/lib jar MANIFEST.MF / bytecode major version
        // would go here (deferred - see README "Extension points").
        return new Result(BuildTool.NONE, null, null);
    }
}
