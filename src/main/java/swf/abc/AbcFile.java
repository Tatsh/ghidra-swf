package swf.abc;

import java.io.IOException;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * A parsed ABC (ActionScript Byte Code) block, as carried by a DoABC or DoABC2 SWF tag. One SWF may
 * contain several of these.
 */
public final class AbcFile {

    public final long startOffset;
    public final int minorVersion;
    public final int majorVersion;
    public final AbcConstantPool pool;
    public final AbcMethodInfo[] methods;
    public final AbcInstanceInfo[] instances;
    public final AbcClassInfo[] classes;
    public final AbcScriptInfo[] scripts;
    public final AbcMethodBody[] bodies;
    /** Optional display name from the DoABC2 tag header. */
    public final String tagName;

    private final Map<Integer, String> methodNames = new HashMap<>();
    private final Map<Integer, AbcMethodBody> bodyByMethodIndex = new HashMap<>();

    private AbcFile(long startOffset, int minorVersion, int majorVersion, AbcConstantPool pool,
            AbcMethodInfo[] methods, AbcInstanceInfo[] instances, AbcClassInfo[] classes,
            AbcScriptInfo[] scripts, AbcMethodBody[] bodies, String tagName) {
        this.startOffset = startOffset;
        this.minorVersion = minorVersion;
        this.majorVersion = majorVersion;
        this.pool = pool;
        this.methods = methods;
        this.instances = instances;
        this.classes = classes;
        this.scripts = scripts;
        this.bodies = bodies;
        this.tagName = tagName;
        buildMethodNames();
        for (AbcMethodBody body : bodies) {
            bodyByMethodIndex.put(body.methodIndex, body);
        }
    }

    /**
     * Parses an ABC block located at [start, end) in the SWF image. {@code start} must point at the
     * minor_version field (i.e. past the DoABC2 flags/name header if present).
     */
    public static AbcFile parse(byte[] image, long start, long end, String tagName)
            throws IOException {
        AbcReader r = new AbcReader(image, start, end);
        int minor = r.readU16();
        int major = r.readU16();
        if (major < 46 || major > 47) {
            throw new IOException("Unsupported ABC version " + major + "." + minor);
        }
        AbcConstantPool pool = AbcConstantPool.parse(r, major, minor);

        int methodCount = r.readU30();
        AbcMethodInfo[] methods = new AbcMethodInfo[methodCount];
        for (int i = 0; i < methodCount; i++) {
            methods[i] = AbcMethodInfo.parse(r);
        }

        int metadataCount = r.readU30();
        for (int i = 0; i < metadataCount; i++) {
            r.readU30(); // name
            int itemCount = r.readU30();
            for (int j = 0; j < itemCount; j++) {
                r.readU30(); // key
                r.readU30(); // value
            }
        }

        int classCount = r.readU30();
        AbcInstanceInfo[] instances = new AbcInstanceInfo[classCount];
        for (int i = 0; i < classCount; i++) {
            instances[i] = AbcInstanceInfo.parse(r);
        }
        AbcClassInfo[] classes = new AbcClassInfo[classCount];
        for (int i = 0; i < classCount; i++) {
            classes[i] = AbcClassInfo.parse(r);
        }

        int scriptCount = r.readU30();
        AbcScriptInfo[] scripts = new AbcScriptInfo[scriptCount];
        for (int i = 0; i < scriptCount; i++) {
            scripts[i] = AbcScriptInfo.parse(r);
        }

        int bodyCount = r.readU30();
        AbcMethodBody[] bodies = new AbcMethodBody[bodyCount];
        for (int i = 0; i < bodyCount; i++) {
            bodies[i] = AbcMethodBody.parse(r);
        }

        return new AbcFile(start, minor, major, pool, methods, instances, classes, scripts, bodies,
                tagName);
    }

    private void buildMethodNames() {
        // Script-level names first so class-derived names win on collision.
        for (int i = 0; i < scripts.length; i++) {
            putName(scripts[i].initMethodIndex, "script" + i + "::init");
            for (AbcTrait trait : scripts[i].traits) {
                nameFromTrait(trait, pool.multinameToString(trait.nameIndex), true);
            }
        }
        for (int i = 0; i < instances.length; i++) {
            String className = pool.multinameToString(instances[i].nameIndex);
            putName(instances[i].initMethodIndex, className + "::" + constructorName(className));
            putName(classes[i].initMethodIndex, className + "::cinit");
            for (AbcTrait trait : instances[i].traits) {
                nameFromTrait(trait, className, false);
            }
            for (AbcTrait trait : classes[i].traits) {
                nameFromTrait(trait, className, false);
            }
        }
    }

    private static String constructorName(String className) {
        int dot = className.lastIndexOf('.');
        return dot < 0 ? className : className.substring(dot + 1);
    }

    private void nameFromTrait(AbcTrait trait, String ownerName, boolean nameIsFull) {
        if (!trait.isMethodKind()) {
            return;
        }
        String local = pool.multinameLocalName(trait.nameIndex);
        if (local.isEmpty()) {
            local = "anon";
        }
        String prefix = "";
        if (trait.kind == AbcTrait.KIND_GETTER) {
            prefix = "get_";
        } else if (trait.kind == AbcTrait.KIND_SETTER) {
            prefix = "set_";
        }
        String name = nameIsFull
                ? namespacePart(trait.nameIndex) + prefix + local
                : ownerName + "::" + prefix + local;
        putName(trait.typeOrIndex, name);
    }

    private String namespacePart(int multinameIndex) {
        String full = pool.multinameToString(multinameIndex);
        String local = pool.multinameLocalName(multinameIndex);
        if (!local.isEmpty() && full.endsWith(local) && full.length() > local.length()) {
            return full.substring(0, full.length() - local.length());
        }
        return "";
    }

    private void putName(int methodIndex, String name) {
        if (methodIndex >= 0 && methodIndex < methods.length) {
            methodNames.put(methodIndex, name);
        }
    }

    /**
     * Best available name for a method: trait/class derived, falling back to the debug name in
     * method_info, then a positional name.
     */
    public String getMethodName(int methodIndex) {
        String name = methodNames.get(methodIndex);
        if (name != null) {
            return name;
        }
        if (methodIndex >= 0 && methodIndex < methods.length) {
            String debugName = pool.getString(methods[methodIndex].nameIndex);
            if (!debugName.isEmpty()) {
                return debugName.replace('/', ':');
            }
        }
        return "method_" + methodIndex;
    }

    public AbcMethodBody getBodyForMethod(int methodIndex) {
        return bodyByMethodIndex.get(methodIndex);
    }

    /** Signature string like {@code (flash.events.Event):void} for comments. */
    public String getMethodSignature(int methodIndex) {
        if (methodIndex < 0 || methodIndex >= methods.length) {
            return "";
        }
        AbcMethodInfo info = methods[methodIndex];
        List<String> params = new ArrayList<>();
        for (int t : info.paramTypes) {
            params.add(pool.multinameToString(t));
        }
        String ret = info.returnTypeIndex == 0 ? "*" : pool.multinameToString(info.returnTypeIndex);
        return "(" + String.join(", ", params) + "):" + ret;
    }
}
