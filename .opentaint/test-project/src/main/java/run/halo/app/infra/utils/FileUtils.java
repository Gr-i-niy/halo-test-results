package run.halo.app.infra.utils;

import java.nio.file.Path;

/**
 * Minimal stub of Halo's project-internal FileUtils for opentaint rule tests.
 * Mirrors the FQN and signature of
 * `run.halo.app.infra.utils.FileUtils#checkDirectoryTraversal(Path, Path)` so
 * that the `halo-zip-slip-sinks` sanitizer pattern matches by full type.
 */
public final class FileUtils {

    private FileUtils() {
    }

    /**
     * In production this throws when `pathToCheck` is not contained in `parentPath`.
     * For test purposes only the signature matters.
     */
    public static void checkDirectoryTraversal(Path parentPath, Path pathToCheck) {
        if (!pathToCheck.normalize().startsWith(parentPath)) {
            throw new RuntimeException("Directory traversal detected: " + pathToCheck);
        }
    }

    public static void checkDirectoryTraversal(String parentPath, String pathToCheck) {
        checkDirectoryTraversal(java.nio.file.Paths.get(parentPath),
            java.nio.file.Paths.get(pathToCheck));
    }

    public static void checkDirectoryTraversal(Path parentPath, String pathToCheck) {
        checkDirectoryTraversal(parentPath, java.nio.file.Paths.get(pathToCheck));
    }
}
