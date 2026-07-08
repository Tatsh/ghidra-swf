package swf.format;

import java.util.ArrayList;
import java.util.List;

/**
 * One AVM1 action record located at an absolute offset in the SWF image.
 * Actions with code &lt; 0x80 are a single byte; actions with code &ge; 0x80
 * carry a UI16 length and that many payload bytes.
 */
public final class Avm1Action {

    public final long offset;
    public final int code;
    public final int payloadLength;
    /** Total record size: 1 (+2 length +payload) bytes. */
    public final int totalLength;

    private Avm1Action(long offset, int code, int payloadLength, int totalLength) {
        this.offset = offset;
        this.code = code;
        this.payloadLength = payloadLength;
        this.totalLength = totalLength;
    }

    public boolean hasPayload() {
        return code >= 0x80;
    }

    public long getPayloadOffset() {
        return offset + 3;
    }

    public long getEndOffset() {
        return offset + totalLength;
    }

    /**
     * Walks the action list in {@code image} over [start, end), stopping at
     * an End action (0x00) or when the range is exhausted.
     */
    public static List<Avm1Action> parse(byte[] image, long start, long end) {
        List<Avm1Action> actions = new ArrayList<>();
        long pos = start;
        while (pos < end) {
            int code = image[(int) pos] & 0xff;
            if (code < 0x80) {
                actions.add(new Avm1Action(pos, code, 0, 1));
                pos += 1;
                if (code == 0x00) {
                    break;
                }
            }
            else {
                if (pos + 3 > end) {
                    break;
                }
                int len = (image[(int) pos + 1] & 0xff) | ((image[(int) pos + 2] & 0xff) << 8);
                int total = 3 + len;
                if (pos + total > end) {
                    total = (int) (end - pos);
                }
                actions.add(new Avm1Action(pos, code, len, total));
                pos += total;
            }
        }
        return actions;
    }
}
