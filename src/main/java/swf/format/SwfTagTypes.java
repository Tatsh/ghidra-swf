package swf.format;

import java.util.HashMap;
import java.util.Map;

/**
 * SWF tag type codes and names, per the SWF File Format Specification v19 and the JPEXS Free Flash
 * Decompiler tag registry.
 */
public final class SwfTagTypes {

    public static final int END = 0;
    public static final int SHOW_FRAME = 1;
    public static final int DEFINE_SHAPE = 2;
    public static final int PLACE_OBJECT = 4;
    public static final int REMOVE_OBJECT = 5;
    public static final int DEFINE_BITS = 6;
    public static final int DEFINE_BUTTON = 7;
    public static final int JPEG_TABLES = 8;
    public static final int SET_BACKGROUND_COLOR = 9;
    public static final int DEFINE_FONT = 10;
    public static final int DEFINE_TEXT = 11;
    public static final int DO_ACTION = 12;
    public static final int DEFINE_FONT_INFO = 13;
    public static final int DEFINE_SOUND = 14;
    public static final int START_SOUND = 15;
    public static final int DEFINE_BUTTON_SOUND = 17;
    public static final int SOUND_STREAM_HEAD = 18;
    public static final int SOUND_STREAM_BLOCK = 19;
    public static final int DEFINE_BITS_LOSSLESS = 20;
    public static final int DEFINE_BITS_JPEG2 = 21;
    public static final int DEFINE_SHAPE2 = 22;
    public static final int DEFINE_BUTTON_CXFORM = 23;
    public static final int PROTECT = 24;
    public static final int PLACE_OBJECT2 = 26;
    public static final int REMOVE_OBJECT2 = 28;
    public static final int DEFINE_SHAPE3 = 32;
    public static final int DEFINE_TEXT2 = 33;
    public static final int DEFINE_BUTTON2 = 34;
    public static final int DEFINE_BITS_JPEG3 = 35;
    public static final int DEFINE_BITS_LOSSLESS2 = 36;
    public static final int DEFINE_EDIT_TEXT = 37;
    public static final int DEFINE_SPRITE = 39;
    public static final int PRODUCT_INFO = 41;
    public static final int FRAME_LABEL = 43;
    public static final int SOUND_STREAM_HEAD2 = 45;
    public static final int DEFINE_MORPH_SHAPE = 46;
    public static final int DEFINE_FONT2 = 48;
    public static final int EXPORT_ASSETS = 56;
    public static final int IMPORT_ASSETS = 57;
    public static final int ENABLE_DEBUGGER = 58;
    public static final int DO_INIT_ACTION = 59;
    public static final int DEFINE_VIDEO_STREAM = 60;
    public static final int VIDEO_FRAME = 61;
    public static final int DEFINE_FONT_INFO2 = 62;
    public static final int DEBUG_ID = 63;
    public static final int ENABLE_DEBUGGER2 = 64;
    public static final int SCRIPT_LIMITS = 65;
    public static final int SET_TAB_INDEX = 66;
    public static final int FILE_ATTRIBUTES = 69;
    public static final int PLACE_OBJECT3 = 70;
    public static final int IMPORT_ASSETS2 = 71;
    public static final int DO_ABC = 72;
    public static final int DEFINE_FONT_ALIGN_ZONES = 73;
    public static final int CSM_TEXT_SETTINGS = 74;
    public static final int DEFINE_FONT3 = 75;
    public static final int SYMBOL_CLASS = 76;
    public static final int METADATA = 77;
    public static final int DEFINE_SCALING_GRID = 78;
    public static final int DO_ABC2 = 82;
    public static final int DEFINE_SHAPE4 = 83;
    public static final int DEFINE_MORPH_SHAPE2 = 84;
    public static final int DEFINE_SCENE_AND_FRAME_LABEL_DATA = 86;
    public static final int DEFINE_BINARY_DATA = 87;
    public static final int DEFINE_FONT_NAME = 88;
    public static final int START_SOUND2 = 89;
    public static final int DEFINE_BITS_JPEG4 = 90;
    public static final int DEFINE_FONT4 = 91;
    public static final int ENABLE_TELEMETRY = 93;
    public static final int PLACE_OBJECT4 = 94;

    private static final Map<Integer, String> NAMES = new HashMap<>();

    static {
        NAMES.put(END, "End");
        NAMES.put(SHOW_FRAME, "ShowFrame");
        NAMES.put(DEFINE_SHAPE, "DefineShape");
        NAMES.put(PLACE_OBJECT, "PlaceObject");
        NAMES.put(REMOVE_OBJECT, "RemoveObject");
        NAMES.put(DEFINE_BITS, "DefineBits");
        NAMES.put(DEFINE_BUTTON, "DefineButton");
        NAMES.put(JPEG_TABLES, "JPEGTables");
        NAMES.put(SET_BACKGROUND_COLOR, "SetBackgroundColor");
        NAMES.put(DEFINE_FONT, "DefineFont");
        NAMES.put(DEFINE_TEXT, "DefineText");
        NAMES.put(DO_ACTION, "DoAction");
        NAMES.put(DEFINE_FONT_INFO, "DefineFontInfo");
        NAMES.put(DEFINE_SOUND, "DefineSound");
        NAMES.put(START_SOUND, "StartSound");
        NAMES.put(DEFINE_BUTTON_SOUND, "DefineButtonSound");
        NAMES.put(SOUND_STREAM_HEAD, "SoundStreamHead");
        NAMES.put(SOUND_STREAM_BLOCK, "SoundStreamBlock");
        NAMES.put(DEFINE_BITS_LOSSLESS, "DefineBitsLossless");
        NAMES.put(DEFINE_BITS_JPEG2, "DefineBitsJPEG2");
        NAMES.put(DEFINE_SHAPE2, "DefineShape2");
        NAMES.put(DEFINE_BUTTON_CXFORM, "DefineButtonCxform");
        NAMES.put(PROTECT, "Protect");
        NAMES.put(PLACE_OBJECT2, "PlaceObject2");
        NAMES.put(REMOVE_OBJECT2, "RemoveObject2");
        NAMES.put(DEFINE_SHAPE3, "DefineShape3");
        NAMES.put(DEFINE_TEXT2, "DefineText2");
        NAMES.put(DEFINE_BUTTON2, "DefineButton2");
        NAMES.put(DEFINE_BITS_JPEG3, "DefineBitsJPEG3");
        NAMES.put(DEFINE_BITS_LOSSLESS2, "DefineBitsLossless2");
        NAMES.put(DEFINE_EDIT_TEXT, "DefineEditText");
        NAMES.put(DEFINE_SPRITE, "DefineSprite");
        NAMES.put(PRODUCT_INFO, "ProductInfo");
        NAMES.put(FRAME_LABEL, "FrameLabel");
        NAMES.put(SOUND_STREAM_HEAD2, "SoundStreamHead2");
        NAMES.put(DEFINE_MORPH_SHAPE, "DefineMorphShape");
        NAMES.put(DEFINE_FONT2, "DefineFont2");
        NAMES.put(EXPORT_ASSETS, "ExportAssets");
        NAMES.put(IMPORT_ASSETS, "ImportAssets");
        NAMES.put(ENABLE_DEBUGGER, "EnableDebugger");
        NAMES.put(DO_INIT_ACTION, "DoInitAction");
        NAMES.put(DEFINE_VIDEO_STREAM, "DefineVideoStream");
        NAMES.put(VIDEO_FRAME, "VideoFrame");
        NAMES.put(DEFINE_FONT_INFO2, "DefineFontInfo2");
        NAMES.put(DEBUG_ID, "DebugID");
        NAMES.put(ENABLE_DEBUGGER2, "EnableDebugger2");
        NAMES.put(SCRIPT_LIMITS, "ScriptLimits");
        NAMES.put(SET_TAB_INDEX, "SetTabIndex");
        NAMES.put(FILE_ATTRIBUTES, "FileAttributes");
        NAMES.put(PLACE_OBJECT3, "PlaceObject3");
        NAMES.put(IMPORT_ASSETS2, "ImportAssets2");
        NAMES.put(DO_ABC, "DoABC");
        NAMES.put(DEFINE_FONT_ALIGN_ZONES, "DefineFontAlignZones");
        NAMES.put(CSM_TEXT_SETTINGS, "CSMTextSettings");
        NAMES.put(DEFINE_FONT3, "DefineFont3");
        NAMES.put(SYMBOL_CLASS, "SymbolClass");
        NAMES.put(METADATA, "Metadata");
        NAMES.put(DEFINE_SCALING_GRID, "DefineScalingGrid");
        NAMES.put(DO_ABC2, "DoABC2");
        NAMES.put(DEFINE_SHAPE4, "DefineShape4");
        NAMES.put(DEFINE_MORPH_SHAPE2, "DefineMorphShape2");
        NAMES.put(DEFINE_SCENE_AND_FRAME_LABEL_DATA, "DefineSceneAndFrameLabelData");
        NAMES.put(DEFINE_BINARY_DATA, "DefineBinaryData");
        NAMES.put(DEFINE_FONT_NAME, "DefineFontName");
        NAMES.put(START_SOUND2, "StartSound2");
        NAMES.put(DEFINE_BITS_JPEG4, "DefineBitsJPEG4");
        NAMES.put(DEFINE_FONT4, "DefineFont4");
        NAMES.put(ENABLE_TELEMETRY, "EnableTelemetry");
        NAMES.put(PLACE_OBJECT4, "PlaceObject4");
    }

    public static String getName(int code) {
        return NAMES.getOrDefault(code, "Unknown" + code);
    }

    private SwfTagTypes() {
    }
}
