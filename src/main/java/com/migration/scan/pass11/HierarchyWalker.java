package com.migration.scan.pass11;

import com.github.javaparser.ast.body.ClassOrInterfaceDeclaration;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;

/**
 * Pass 11 (README "Extension points not yet ported" - "3-level extends
 * chain walk (JavaParser symbol solver, already a pom.xml dependency, makes
 * this straightforward)").
 *
 * Implemented WITHOUT wiring up the full symbol solver against the target
 * project's actual compile classpath, deliberately: this tool runs before
 * any build/compile step of the project it scans (that's the whole point -
 * zero LLM tokens, zero dependency on the target project even compiling
 * here), so a real classpath to resolve external supertypes against is not
 * reliably available. Walking by SIMPLE NAME across the set of classes this
 * tool has already parsed in the same source tree is more honest: it
 * resolves exactly as far as the scanned source tree actually contains the
 * superclass, and stops - rather than guessing - the moment a supertype
 * isn't found locally (e.g. it comes from a library jar, which is exactly
 * the case DaoClassDiscovery.classify() already handles via its own
 * field/extends-name checks, not this pass).
 */
public final class HierarchyWalker {

    private final Map<String, ClassOrInterfaceDeclaration> classesBySimpleName;

    public HierarchyWalker(Map<String, ClassOrInterfaceDeclaration> classesBySimpleName) {
        this.classesBySimpleName = classesBySimpleName;
    }

    /**
     * Returns the extends chain starting from cls's immediate superclass,
     * up to maxDepth levels, stopping early if a superclass name isn't
     * resolvable within the scanned source tree (a library/JDK type).
     */
    public List<String> walkExtendsChain(ClassOrInterfaceDeclaration cls, int maxDepth) {
        List<String> chain = new ArrayList<>();
        ClassOrInterfaceDeclaration current = cls;
        for (int depth = 0; depth < maxDepth; depth++) {
            if (current.getExtendedTypes().isEmpty()) break;
            String parentName = current.getExtendedTypes().get(0).getNameAsString();
            chain.add(parentName);
            ClassOrInterfaceDeclaration parent = classesBySimpleName.get(parentName);
            if (parent == null) break; // not resolvable within this source tree - stop, don't guess
            current = parent;
        }
        return chain;
    }
}
