package swf.resources;

/**
 * One extractable embedded resource (sound, image, binary) recovered from a SWF,
 * already repaired into a self-contained, playable or viewable file in
 * {@link #data}. Produced by {@link ResourceExtractor}.
 */
public final class SwfResource {

    /** Absolute address (tag header offset) of the defining tag. */
    public final long address;
    /** Character id, or -1 for resources without one (for example streaming sound). */
    public final int characterId;
    public final String name;
    public final String type;
    public final String extension;
    public final byte[] data;

    public SwfResource(long address, int characterId, String name, String type, String extension,
            byte[] data) {
        this.address = address;
        this.characterId = characterId;
        this.name = name;
        this.type = type;
        this.extension = extension;
        this.data = data;
    }

    /** Returns a copy with a different name (used when the user renames a resource). */
    public SwfResource withName(String newName) {
        return new SwfResource(address, characterId, newName, type, extension, data);
    }

    public int size() {
        return data == null ? 0 : data.length;
    }

    /** A file name combining the resource name and its extension. */
    public String fileName() {
        String base = name == null || name.isEmpty() ? "resource" : name;
        base = base.replaceAll("[^A-Za-z0-9._-]", "_");
        return base + "." + extension;
    }
}
