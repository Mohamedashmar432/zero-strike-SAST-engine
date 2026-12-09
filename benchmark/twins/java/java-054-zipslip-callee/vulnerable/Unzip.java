import java.io.File;
import java.io.InputStream;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;

public class Unzip {
    public void extract(InputStream in, File destDir) throws Exception {
        ZipInputStream zis = new ZipInputStream(in);
        ZipEntry entry = zis.getNextEntry();
        while (entry != null) {
            File out = new File(destDir, entry.getName()); // zs-expect: CWE-22
            entry = zis.getNextEntry();
        }
    }
}
