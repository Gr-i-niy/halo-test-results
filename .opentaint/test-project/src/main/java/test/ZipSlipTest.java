package test;

import org.opentaint.sast.test.util.PositiveRuleSample;
import org.opentaint.sast.test.util.NegativeRuleSample;

import java.io.FileOutputStream;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;

import org.apache.commons.io.FilenameUtils;
import run.halo.app.infra.utils.FileUtils;

public class ZipSlipTest {

    // ---------- positive samples ----------

    @PositiveRuleSample(value = "java/security/halo-zip-slip.yaml", id = "halo-zip-slip")
    public void resolveThenFilesCopy(ZipInputStream zis, Path dir) throws IOException {
        ZipEntry entry = zis.getNextEntry();
        Path out = dir.resolve(entry.getName());
        Files.copy(zis, out);
    }

    @PositiveRuleSample(value = "java/security/halo-zip-slip.yaml", id = "halo-zip-slip")
    public void resolveThenFilesWrite(ZipInputStream zis, Path dir, byte[] data) throws IOException {
        ZipEntry entry = zis.getNextEntry();
        Path out = dir.resolve(entry.getName());
        Files.write(out, data);
    }

    @PositiveRuleSample(value = "java/security/halo-zip-slip.yaml", id = "halo-zip-slip")
    public void resolveThenNewOutputStream(ZipInputStream zis, Path dir) throws IOException {
        ZipEntry entry = zis.getNextEntry();
        Path out = dir.resolve(entry.getName());
        Files.newOutputStream(out);
    }

    @PositiveRuleSample(value = "java/security/halo-zip-slip.yaml", id = "halo-zip-slip")
    public void entryNameToFileOutputStream(ZipInputStream zis, java.io.File dir) throws IOException {
        ZipEntry entry = zis.getNextEntry();
        java.io.File out = new java.io.File(dir, entry.getName());
        new FileOutputStream(out);
    }

    // ---------- negative samples ----------

    @NegativeRuleSample(value = "java/security/halo-zip-slip.yaml", id = "halo-zip-slip")
    public void sanitizedByFilenameUtils(ZipInputStream zis, Path dir) throws IOException {
        ZipEntry entry = zis.getNextEntry();
        String safe = FilenameUtils.getName(entry.getName());
        Path out = dir.resolve(safe);
        Files.copy(zis, out);
    }

    @NegativeRuleSample(value = "java/security/halo-zip-slip.yaml", id = "halo-zip-slip")
    public void noSink(ZipInputStream zis) throws IOException {
        ZipEntry entry = zis.getNextEntry();
        String _name = entry.getName();
        // not used in any filesystem operation
    }

    @NegativeRuleSample(value = "java/security/halo-zip-slip.yaml", id = "halo-zip-slip")
    public void hardcodedTarget(ZipInputStream zis, Path dir) throws IOException {
        Path out = dir.resolve("safe.txt");
        Files.copy(zis, out);
    }

    // Reproduces the FileUtils.unzip pattern in
    // application/.../infra/utils/FileUtils.java: the resolved entry path is
    // validated by run.halo.app.infra.utils.FileUtils#checkDirectoryTraversal
    // before any filesystem write — flow should be killed by the sanitizer.
    @NegativeRuleSample(value = "java/security/halo-zip-slip.yaml", id = "halo-zip-slip")
    public void unzipWithCheckDirectoryTraversal(ZipInputStream zis, Path dir) throws IOException {
        ZipEntry entry = zis.getNextEntry();
        while (entry != null) {
            Path entryPath = dir.resolve(entry.getName());
            FileUtils.checkDirectoryTraversal(dir, entryPath);
            if (Files.notExists(entryPath.getParent())) {
                Files.createDirectories(entryPath.getParent());
            }
            if (entry.isDirectory()) {
                Files.createDirectory(entryPath);
            } else {
                Files.copy(zis, entryPath);
            }
            entry = zis.getNextEntry();
        }
    }
}
