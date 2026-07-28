package swf.format;

import java.util.Arrays;

import javax.crypto.Cipher;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * Decrypts HARMAN-encrypted SWFs. HARMAN (which maintains the Adobe AIR runtime post-Adobe) can
 * encrypt a SWF; the encryption is marked by a lowercase leading signature byte (cWS / zWS / fWS).
 * After decryption the file is a normal CWS / ZWS / FWS image.
 *
 * <p>
 * Algorithm ported from JPEXS {@code HarmanSwfEncrypt} (in turn based on NathaanTFM's
 * swfdecrypt.py): a 32-bit length is XORed with a key derived from the header, the body is
 * AES-128/CBC decrypted with a 256-bit key stored (obfuscated) at the end of the file, and an IV
 * built from the header.
 */
public final class HarmanDecrypt {

    private static final String GLOBAL_KEY = "Adobe AIR SDK (c) 2021 HARMAN Internation Industries Incorporated";

    private HarmanDecrypt() {
    }

    /** True if the 8-byte header marks a HARMAN-encrypted SWF (lowercase c/z/f). */
    public static boolean isEncrypted(byte[] header) {
        if (header.length < 3 || header[1] != 'W' || header[2] != 'S') {
            return false;
        }
        int c = header[0] & 0xff;
        return c == 'c' || c == 'z' || c == 'f';
    }

    /**
     * Decrypts {@code raw} into a normal (uppercase-signature) SWF image.
     *
     * @throws Exception
     *             if decryption fails (wrong scheme / corrupt data)
     */
    public static byte[] decrypt(byte[] raw) throws Exception {
        byte[] header = Arrays.copyOfRange(raw, 0, 8);
        header[0] -= 32; // to uppercase

        long key = getKey(header);

        int pos = 8;
        byte[] encLenBytes = Arrays.copyOfRange(raw, pos, pos + 4);
        pos += 4;
        long encryptedLength = unpack(encLenBytes, 0);
        int decryptedLength = (int) (encryptedLength ^ key);
        int paddedLength = (decryptedLength + 0x1F) & ~0x1F;

        byte[] aesIV = new byte[16];
        System.arraycopy(header, 0, aesIV, 0, 8);
        System.arraycopy(encLenBytes, 0, aesIV, 8, 4);
        aesIV[12] = (byte) (key & 0xff);
        aesIV[13] = (byte) ((key >> 8) & 0xff);
        aesIV[14] = (byte) ((key >> 16) & 0xff);
        aesIV[15] = (byte) ((key >> 24) & 0xff);
        for (int i = 0; i < 16; i++) {
            aesIV[i] ^= GLOBAL_KEY.charAt(i);
        }

        byte[] data = Arrays.copyOfRange(raw, pos, pos + paddedLength);
        pos += paddedLength;
        byte[] aesKeyData = Arrays.copyOfRange(raw, pos, pos + 32);

        byte[] aesKey = new byte[32];
        for (int i = 0; i < 32; i += 4) {
            long value = unpack(aesKeyData, i);
            if ((i & 4) == 4) {
                value -= key;
            } else {
                value += key;
            }
            aesKey[i] = (byte) (value & 0xff);
            aesKey[i + 1] = (byte) ((value >> 8) & 0xff);
            aesKey[i + 2] = (byte) ((value >> 16) & 0xff);
            aesKey[i + 3] = (byte) ((value >> 24) & 0xff);
        }

        Cipher cipher = Cipher.getInstance("AES/CBC/NoPadding");
        cipher.init(Cipher.DECRYPT_MODE, new SecretKeySpec(aesKey, "AES"),
                new IvParameterSpec(aesIV));
        byte[] decrypted = cipher.doFinal(data);
        byte[] body = Arrays.copyOfRange(decrypted, 0, decryptedLength);

        byte[] out = new byte[8 + body.length];
        System.arraycopy(header, 0, out, 0, 8);
        System.arraycopy(body, 0, out, 8, body.length);
        return out;
    }

    private static long getKey(byte[] data) {
        int dsum = 0;
        for (byte b : data) {
            dsum += b & 0xff;
        }
        int dmod = dsum % GLOBAL_KEY.length();
        String s = GLOBAL_KEY.substring(dmod) + GLOBAL_KEY.substring(0, dmod) + " EncryptSWF "
                + dsum;
        long ret = 0;
        for (int i = 0; i < s.length(); i++) {
            ret *= 31;
            ret += s.charAt(i);
        }
        return ret & 0xffffffffL;
    }

    private static long unpack(byte[] data, int start) {
        return (data[start] & 0xffL) | ((data[start + 1] & 0xffL) << 8)
                | ((data[start + 2] & 0xffL) << 16) | ((data[start + 3] & 0xffL) << 24);
    }
}
