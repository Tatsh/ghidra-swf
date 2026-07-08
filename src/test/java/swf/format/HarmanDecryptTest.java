package swf.format;

import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import org.junit.Test;

public class HarmanDecryptTest {

    @Test
    public void detectsLowercaseSignatures() {
        assertTrue(HarmanDecrypt.isEncrypted(new byte[] { 'c', 'W', 'S', 51 }));
        assertTrue(HarmanDecrypt.isEncrypted(new byte[] { 'z', 'W', 'S', 51 }));
        assertTrue(HarmanDecrypt.isEncrypted(new byte[] { 'f', 'W', 'S', 51 }));
    }

    @Test
    public void ignoresStandardSignatures() {
        assertFalse(HarmanDecrypt.isEncrypted(new byte[] { 'C', 'W', 'S', 6 }));
        assertFalse(HarmanDecrypt.isEncrypted(new byte[] { 'F', 'W', 'S', 6 }));
        assertFalse(HarmanDecrypt.isEncrypted(new byte[] { 'Z', 'W', 'S', 13 }));
        assertFalse(HarmanDecrypt.isEncrypted(new byte[] { 'c', 'X', 'S', 1 }));
    }
}
