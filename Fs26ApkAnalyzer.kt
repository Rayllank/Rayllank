package com.example.fs20injetordemod

import java.io.BufferedInputStream
import java.io.File
import java.io.InputStream
import java.io.RandomAccessFile
import java.util.Locale
import java.util.zip.ZipEntry
import java.util.zip.ZipFile

/**
 * Analisador FS26 mobile:
 *
 * - APK / ZIP preflight
 * - mods FS25 / MobHub
 * - modDesc.xml
 * - storeItems
 * - vehicleTypes
 * - specializations
 * - Lua
 * - I3D / shapes
 * - dependências
 * - runtime forensics
 *
 * Não altera arquivos.
 */
object Fs26ApkAnalyzer {

    const val ANALYZER_VERSION =
        "4.5-no-gar-scan"

    private const val MAX_TEXT_SIZE =
        4L * 1024L * 1024L

    private const val SCAN_BUFFER_SIZE =
        1024 * 1024

    private val runtimeTerms =
        listOf(
            "hookLiftTrailer",
            "HookLiftTrailer",
            "hookLiftContainer",
            "HookLiftContainer",
            "hookLiftContainerTrailer",

            "dynamicMountAttacher",
            "DynamicMountAttacher",
            "dynamicMount",
            "DynamicMount",

            "vehicleTypes",
            "specializations",

            "registerVehicleType",
            "registerSpecialization",

            "modDesc.xml",
            "\$data/mods/",

            "loadMod",
            "loadMods",

            "source(",

            "addModEventListener",
            "removeModEventListener",

            "SpecializationUtil",

            "VehicleTypeManager",

            "g_vehicleTypeManager",
            "g_specializationManager",
            "g_modManager",

            "modDirectory",
            "modsDirectory",

            "modName",
            "currentModName",
            "currentModDirectory",

            "loadMap",
            "mapManager",

            "registerObjectClassName",
            "registerEventListener",

            "onLoad",
            "onPostLoad",
            "onUpdate",
            "onUpdateTick",
            "onDelete",
            "onRegisterActionEvents",

            "onReadStream",
            "onWriteStream",

            "extraSourceFiles",
            "extraSourceFile",

            "storeItems",

            "loadFromXML",
            "loadMapData",

            "getModDirectory",
            "getModName",

            "modManager",
            "ModManager",

            "modsFolder",
            "modFolder",

            "zipFile",
            "ZipFile"
        )

    private val l10nTerms =
        listOf(
            "function_hookLift",
            "function_hookLiftContainer"
        )

    private data class RuntimeHit(
        val term: String,
        val path: String,
        val sourceKind: String
    )

    private data class VehicleTypeInfo(
        val name: String,
        val parent: String?,
        val className: String?,
        val filename: String?,
        val specializations: List<String>
    )

    private data class CustomSpecializationInfo(
        val name: String,
        val className: String?,
        val filename: String?
    )

    private data class ModDescInfo(
        val path: String,
        val folder: String,
        val title: String?,
        val author: String?,
        val version: String?,
        val descVersion: String?,
        val vehicleTypes: List<VehicleTypeInfo>,
        val customSpecializations: List<CustomSpecializationInfo>,
        val jointTypes: List<String>,
        val storeItems: List<String>,
        val l10nKeys: List<String>,
        val extraSources: List<String>,
        val mapConfigs: List<String>,
        val dependencies: List<String>
    )

    private data class LuaScriptInfo(
        val path: String,
        val modFolder: String?,
        val referencedByModDesc: Boolean,
        val entrypoints: List<String>,
        val runtimeMarkers: List<String>
    )

    private data class CentralEntryInfo(
        val name: String,
        val localHeaderOffset: Long,
        val method: Int,
        val compressedSize: Long,
        val uncompressedSize: Long
    )

    private data class ApkPreflight(
        val ok: Boolean,
        val fatal: List<String>,
        val warnings: List<String>,
        val details: List<String>
    ) {

        fun render(): String =
            buildString {

                appendLine(
                    "--- APK / ZIP PREFLIGHT v3.6 ---"
                )

                appendLine(
                    "Veredito estrutural: " +
                        if (ok) {
                            "APROVADO"
                        } else {
                            "REPROVADO"
                        }
                )

                details.forEach {
                    appendLine(
                        "  • $it"
                    )
                }

                if (fatal.isNotEmpty()) {

                    appendLine(
                        "Erros fatais:"
                    )

                    fatal.forEach {
                        appendLine(
                            "  ✗ $it"
                        )
                    }
                }

                if (warnings.isNotEmpty()) {

                    appendLine(
                        "Avisos:"
                    )

                    warnings.forEach {
                        appendLine(
                            "  ! $it"
                        )
                    }
                }
            }.trimEnd()
    }

    // ============================================================
    // XML HELPERS
    // ============================================================

    private fun attr(
        tag: String,
        name: String
    ): String? {

        return Regex(
            """\b${Regex.escape(name)}\s*=\s*["']([^"']+)["']""",
            RegexOption.IGNORE_CASE
        ).find(tag)
            ?.groupValues
            ?.getOrNull(1)
            ?.trim()
    }

    private fun firstTagText(
        xml: String,
        tag: String
    ): String? {

        return Regex(
            """<${Regex.escape(tag)}(?:\s[^>]*)?>\s*([^<]+?)\s*</${Regex.escape(tag)}>""",
            setOf(
                RegexOption.IGNORE_CASE,
                RegexOption.DOT_MATCHES_ALL
            )
        ).find(xml)
            ?.groupValues
            ?.getOrNull(1)
            ?.trim()
    }

    // ============================================================
    // PATH
    // ============================================================

    private fun normalize(
        path: String
    ): String {

        var value =
            path.replace(
                '\\',
                '/'
            )

        while (
            value.startsWith("./")
        ) {
            value =
                value.substring(2)
        }

        while (
            value.contains("//")
        ) {
            value =
                value.replace(
                    "//",
                    "/"
                )
        }

        return value
            .trimStart('/')
    }

    private fun resolveDots(
        path: String
    ): String {

        val parts =
            ArrayList<String>()

        for (
            part in normalize(path).split('/')
        ) {

            when (part) {

                "",
                "." -> Unit

                ".." -> {

                    if (
                        parts.isNotEmpty()
                    ) {
                        parts.removeAt(
                            parts.lastIndex
                        )
                    }
                }

                else -> {
                    parts.add(part)
                }
            }
        }

        return parts.joinToString("/")
    }

    // ============================================================
    // TEXT READER
    // ============================================================

    private fun readText(
        zip: ZipFile,
        entry: ZipEntry
    ): String? {

        if (
            entry.isDirectory ||
            entry.size <= 0 ||
            entry.size > MAX_TEXT_SIZE
        ) {
            return null
        }

        return try {

            zip.getInputStream(entry).use {

                String(
                    it.readBytes(),
                    Charsets.UTF_8
                ).removePrefix(
                    "\uFEFF"
                )
            }

        } catch (_: Exception) {

            null
        }
    }

    // ============================================================
    // MODDESC PARSER
    // ============================================================

    private fun parseModDesc(
        path: String,
        xml: String
    ): ModDescInfo {

        val folder =
            normalize(path)
                .substringBeforeLast(
                    '/',
                    ""
                )

        val rootTag =
            Regex(
                """<modDesc\b([^>]*)>""",
                RegexOption.IGNORE_CASE
            ).find(xml)
                ?.value
                .orEmpty()

        // --------------------------------------------------------
        // VEHICLE TYPES
        // --------------------------------------------------------

        val vehicleTypesBlock =
            Regex(
                """<vehicleTypes(?:\s[^>]*)?>(.*?)</vehicleTypes>""",
                setOf(
                    RegexOption.IGNORE_CASE,
                    RegexOption.DOT_MATCHES_ALL
                )
            ).find(xml)
                ?.groupValues
                ?.getOrNull(1)
                .orEmpty()

        val vehicleTypes =
            Regex(
                """<type\b([^>]*)>(.*?)</type>""",
                setOf(
                    RegexOption.IGNORE_CASE,
                    RegexOption.DOT_MATCHES_ALL
                )
            ).findAll(
                vehicleTypesBlock
            ).mapNotNull { match ->

                val openTag =
                    "<type${match.groupValues[1]}>"

                val name =
                    attr(
                        openTag,
                        "name"
                    )
                        ?: return@mapNotNull null

                val body =
                    match.groupValues[2]

                val specs =
                    Regex(
                        """<specialization\b[^>]*\bname\s*=\s*["']([^"']+)["'][^>]*/?>""",
                        RegexOption.IGNORE_CASE
                    ).findAll(body)
                        .map {
                            it.groupValues[1]
                                .trim()
                        }
                        .filter {
                            it.isNotBlank()
                        }
                        .distinct()
                        .toList()

                VehicleTypeInfo(
                    name = name,

                    parent =
                        attr(
                            openTag,
                            "parent"
                        ),

                    className =
                        attr(
                            openTag,
                            "className"
                        ),

                    filename =
                        attr(
                            openTag,
                            "filename"
                        ),

                    specializations =
                        specs
                )
            }.toList()

        // --------------------------------------------------------
        // CUSTOM SPECIALIZATIONS
        // --------------------------------------------------------

        val specializationBlock =
            Regex(
                """<specializations(?:\s[^>]*)?>(.*?)</specializations>""",
                setOf(
                    RegexOption.IGNORE_CASE,
                    RegexOption.DOT_MATCHES_ALL
                )
            ).find(xml)
                ?.groupValues
                ?.getOrNull(1)
                .orEmpty()

        val customSpecializations =
            Regex(
                """<specialization\b([^>]*)/?>""",
                RegexOption.IGNORE_CASE
            ).findAll(
                specializationBlock
            ).mapNotNull { match ->

                val tag =
                    "<specialization${match.groupValues[1]}/>"

                val name =
                    attr(
                        tag,
                        "name"
                    )
                        ?: return@mapNotNull null

                CustomSpecializationInfo(
                    name = name,

                    className =
                        attr(
                            tag,
                            "className"
                        ),

                    filename =
                        attr(
                            tag,
                            "filename"
                        )
                )
            }.toList()

        // --------------------------------------------------------
        // JOINT TYPES
        // --------------------------------------------------------

        val jointBlock =
            Regex(
                """<jointTypes(?:\s[^>]*)?>(.*?)</jointTypes>""",
                setOf(
                    RegexOption.IGNORE_CASE,
                    RegexOption.DOT_MATCHES_ALL
                )
            ).find(xml)
                ?.groupValues
                ?.getOrNull(1)
                .orEmpty()

        val jointTypes =
            Regex(
                """<jointType\b[^>]*\bname\s*=\s*["']([^"']+)["'][^>]*/?>""",
                RegexOption.IGNORE_CASE
            ).findAll(jointBlock)
                .map {
                    it.groupValues[1]
                        .trim()
                }
                .filter {
                    it.isNotBlank()
                }
                .distinct()
                .toList()

        // --------------------------------------------------------
        // STORE ITEMS
        // --------------------------------------------------------

        val storeBlock =
            Regex(
                """<storeItems(?:\s[^>]*)?>(.*?)</storeItems>""",
                setOf(
                    RegexOption.IGNORE_CASE,
                    RegexOption.DOT_MATCHES_ALL
                )
            ).find(xml)
                ?.groupValues
                ?.getOrNull(1)
                .orEmpty()

        val storeItems =
            Regex(
                """<storeItem\b[^>]*\bxmlFilename\s*=\s*["']([^"']+)["'][^>]*/?>""",
                RegexOption.IGNORE_CASE
            ).findAll(storeBlock)
                .map {
                    it.groupValues[1]
                        .trim()
                }
                .filter {
                    it.isNotBlank()
                }
                .distinct()
                .toList()

        // --------------------------------------------------------
        // L10N
        // --------------------------------------------------------

        val l10nKeys =
            Regex(
                """<text\b[^>]*\bname\s*=\s*["']([^"']+)["'][^>]*>""",
                RegexOption.IGNORE_CASE
            ).findAll(xml)
                .map {
                    it.groupValues[1]
                        .trim()
                }
                .filter {
                    it.isNotBlank()
                }
                .distinct()
                .toList()

        // --------------------------------------------------------
        // EXTRA SOURCES
        // --------------------------------------------------------

        val extraSources =
            Regex(
                """<extraSourceFile\b[^>]*\bfilename\s*=\s*["']([^"']+)["'][^>]*/?>""",
                RegexOption.IGNORE_CASE
            ).findAll(xml)
                .map {
                    it.groupValues[1]
                        .trim()
                }
                .filter {
                    it.isNotBlank()
                }
                .distinct()
                .toList()

        // --------------------------------------------------------
        // MAP CONFIGS
        // --------------------------------------------------------

        val mapConfigs =
            sequenceOf(

                Regex(
                    """<map\b[^>]*\bconfigFilename\s*=\s*["']([^"']+)["'][^>]*/?>""",
                    RegexOption.IGNORE_CASE
                ),

                Regex(
                    """<map\b[^>]*\bfilename\s*=\s*["']([^"']+)["'][^>]*/?>""",
                    RegexOption.IGNORE_CASE
                )

            ).flatMap { rx ->

                rx.findAll(xml)
                    .map {
                        it.groupValues[1]
                            .trim()
                    }

            }.filter {
                it.isNotBlank()
            }.distinct()
                .toList()

        // --------------------------------------------------------
        // DEPENDENCIES
        // --------------------------------------------------------

        val dependencies =
            Regex(
                """<dependency\b[^>]*\b(?:modName|name)\s*=\s*["']([^"']+)["'][^>]*/?>""",
                RegexOption.IGNORE_CASE
            ).findAll(xml)
                .map {
                    it.groupValues[1]
                        .trim()
                }
                .filter {
                    it.isNotBlank()
                }
                .distinct()
                .toList()

        // --------------------------------------------------------
        // TITLE
        // --------------------------------------------------------

        val title =
            Regex(
                """<title(?:\s[^>]*)?>.*?<en>\s*(.*?)\s*</en>.*?</title>""",
                setOf(
                    RegexOption.IGNORE_CASE,
                    RegexOption.DOT_MATCHES_ALL
                )
            ).find(xml)
                ?.groupValues
                ?.getOrNull(1)
                ?.trim()
                ?: firstTagText(
                    xml,
                    "title"
                )

        return ModDescInfo(
            path =
                normalize(path),

            folder =
                folder,

            title =
                title,

            author =
                firstTagText(
                    xml,
                    "author"
                ),

            version =
                firstTagText(
                    xml,
                    "version"
                ),

            descVersion =
                attr(
                    rootTag,
                    "descVersion"
                ),

            vehicleTypes =
                vehicleTypes,

            customSpecializations =
                customSpecializations,

            jointTypes =
                jointTypes,

            storeItems =
                storeItems,

            l10nKeys =
                l10nKeys,

            extraSources =
                extraSources,

            mapConfigs =
                mapConfigs,

            dependencies =
                dependencies
        )
    }

    // ============================================================
    // MOD DETECTION
    // ============================================================

    private fun detectMods(
        zip: ZipFile,
        entries: List<ZipEntry>
    ): List<ModDescInfo> {

        return entries.asSequence()

            .filterNot {
                it.isDirectory
            }

            .filter {

                normalize(it.name)
                    .substringAfterLast('/')
                    .equals(
                        "modDesc.xml",
                        true
                    )
            }

            .mapNotNull { entry ->

                val xml =
                    readText(
                        zip,
                        entry
                    )
                        ?: return@mapNotNull null

                try {

                    parseModDesc(
                        normalize(entry.name),
                        xml
                    )

                } catch (_: Exception) {

                    null
                }
            }

            .toList()
    }

    // ============================================================
    // MOD PATH RESOLUTION
    // ============================================================

    private fun resolveModStorePath(
        mod: ModDescInfo,
        relative: String
    ): String {

        var clean =
            relative.trim()
                .replace(
                    '\\',
                    '/'
                )

        if (
            clean.startsWith(
                "\$data/mods/",
                true
            )
        ) {

            clean =
                clean.substring(
                    "\$data/".length
                )

            return resolveDots(
                "assets/data/$clean"
            )
        }

        if (
            clean.startsWith(
                "\$data/",
                true
            )
        ) {

            clean =
                clean.substring(
                    "\$data/".length
                )

            return resolveDots(
                "assets/data/$clean"
            )
        }

        if (
            clean.startsWith(
                "assets/",
                true
            )
        ) {

            return resolveDots(
                clean
            )
        }

        if (
            clean.startsWith(
                "data/",
                true
            )
        ) {

            return resolveDots(
                "assets/$clean"
            )
        }

        clean =
            normalize(clean)

        return resolveDots(
            "${mod.folder}/$clean"
        )
    }

    // ============================================================
    // LUA
    // ============================================================

    private fun analyzeLuaScripts(
        zip: ZipFile,
        entries: List<ZipEntry>,
        mods: List<ModDescInfo>
    ): List<LuaScriptInfo> {

        val referencedLua =
            LinkedHashSet<String>()

        mods.forEach { mod ->

            mod.customSpecializations
                .mapNotNull {
                    it.filename
                }
                .forEach {

                    referencedLua.add(
                        resolveModStorePath(
                            mod,
                            it
                        ).lowercase(
                            Locale.US
                        )
                    )
                }

            mod.extraSources.forEach {

                referencedLua.add(
                    resolveModStorePath(
                        mod,
                        it
                    ).lowercase(
                        Locale.US
                    )
                )
            }

            mod.vehicleTypes
                .mapNotNull {
                    it.filename
                }
                .forEach {

                    if (
                        it.endsWith(
                            ".lua",
                            true
                        )
                    ) {

                        referencedLua.add(
                            resolveModStorePath(
                                mod,
                                it
                            ).lowercase(
                                Locale.US
                            )
                        )
                    }
                }
        }

        val entrypointNames =
            listOf(
                "source(",
                "addModEventListener",
                "registerEventListener",
                "registerObjectClassName",
                "registerSpecialization",
                "registerVehicleType",
                "onLoad",
                "onPostLoad",
                "onUpdate",
                "onUpdateTick",
                "onDelete",
                "onRegisterActionEvents",
                "onReadStream",
                "onWriteStream"
            )

        val runtimeMarkers =
            listOf(
                "SpecializationUtil",
                "VehicleTypeManager",
                "g_vehicleTypeManager",
                "g_specializationManager",
                "g_modManager",
                "g_currentModName",
                "g_currentModDirectory",
                "\$data/mods/",
                "modDesc.xml"
            )

        return entries.asSequence()

            .filterNot {
                it.isDirectory
            }

            .filter {
                normalize(it.name)
                    .endsWith(
                        ".lua",
                        true
                    )
            }

            .mapNotNull { entry ->

                val path =
                    normalize(
                        entry.name
                    )

                val content =
                    readText(
                        zip,
                        entry
                    )
                        ?: return@mapNotNull null

                val modFolder =
                    mods.firstOrNull {

                        path.startsWith(
                            it.folder + "/",
                            true
                        )
                    }?.folder

                val entrypoints =
                    entrypointNames.filter {

                        content.contains(
                            it,
                            true
                        )
                    }

                val markers =
                    runtimeMarkers.filter {

                        content.contains(
                            it,
                            true
                        )
                    }

                LuaScriptInfo(
                    path = path,

                    modFolder =
                        modFolder,

                    referencedByModDesc =
                        referencedLua.contains(
                            path.lowercase(
                                Locale.US
                            )
                        ),

                    entrypoints =
                        entrypoints,

                    runtimeMarkers =
                        markers
                )
            }

            .toList()
    }

    private fun summarizeLuaScripts(
        scripts: List<LuaScriptInfo>
    ): String {

        return buildString {

            appendLine(
                "--- MOD LOADER / LUA ---"
            )

            appendLine(
                "Scripts Lua encontrados: ${scripts.size}"
            )

            appendLine(
                "Referenciados por modDesc: " +
                    scripts.count {
                        it.referencedByModDesc
                    }
            )

            appendLine(
                "Com entrypoints/runtime markers: " +
                    scripts.count {
                        it.entrypoints.isNotEmpty() ||
                            it.runtimeMarkers.isNotEmpty()
                    }
            )

            if (
                scripts.isEmpty()
            ) {

                appendLine(
                    "Nenhum script Lua foi encontrado."
                )

                return@buildString
            }

            scripts.filter {

                it.referencedByModDesc ||
                    it.entrypoints.isNotEmpty() ||
                    it.runtimeMarkers.isNotEmpty()

            }.take(
                80
            ).forEach { script ->

                appendLine()

                appendLine(
                    "• ${script.path}"
                )

                appendLine(
                    "  modDescRef=" +
                        if (
                            script.referencedByModDesc
                        ) {
                            "SIM"
                        } else {
                            "NÃO"
                        }
                )

                if (
                    script.entrypoints.isNotEmpty()
                ) {

                    appendLine(
                        "  entrypoints=" +
                            script.entrypoints.joinToString(
                                ", "
                            )
                    )
                }

                if (
                    script.runtimeMarkers.isNotEmpty()
                ) {

                    appendLine(
                        "  markers=" +
                            script.runtimeMarkers.joinToString(
                                ", "
                            )
                    )
                }
            }

            val relevantCount =
                scripts.count {

                    it.referencedByModDesc ||
                        it.entrypoints.isNotEmpty() ||
                        it.runtimeMarkers.isNotEmpty()
                }

            if (
                relevantCount > 80
            ) {

                appendLine()

                appendLine(
                    "...mais ${relevantCount - 80} script(s) relevantes omitidos"
                )
            }
        }.trimEnd()
    }

    // ============================================================
    // CATALOG PATH
    // ============================================================

    private fun resolveCatalogStorePath(
        rawValue: String
    ): String {

        var raw =
            rawValue.trim()
                .replace(
                    '\\',
                    '/'
                )

        raw = when {
            raw.startsWith("\$moddir\$/", true) ->
                raw.substring("\$moddir\$/".length)

            raw.startsWith("\$moddir\$", true) ->
                raw.substring("\$moddir\$".length).trimStart('/')

            raw.startsWith("\$moddir/", true) ->
                raw.substring("\$moddir/".length)

            else -> raw
        }

        while (
            raw.startsWith("./")
        ) {
            raw =
                raw.substring(2)
        }

        if (
            raw.startsWith(
                "\$data/",
                true
            )
        ) {

            raw =
                raw.substring(
                    "\$data/".length
                )

            return resolveDots(
                "assets/data/$raw"
            )
        }

        if (
            raw.startsWith(
                "assets/",
                true
            )
        ) {
            return resolveDots(raw)
        }

        if (
            raw.startsWith(
                "data/",
                true
            )
        ) {
            return resolveDots(
                "assets/$raw"
            )
        }

        return resolveDots(
            normalize(raw)
        )
    }

    // ============================================================
    // VEHICLE TYPE
    // ============================================================

    private fun extractVehicleType(
        xml: String
    ): String? {

        return Regex(
            """<vehicle\s+[^>]*\btype\s*=\s*["']([^"']+)["']""",
            RegexOption.IGNORE_CASE
        ).find(xml)
            ?.groupValues
            ?.getOrNull(1)
            ?.trim()
    }

    // ============================================================
    // MOD LOADER FORENSICS
    // ============================================================

    private fun summarizeModLoaderForensics(
        zip: ZipFile,
        entries: List<ZipEntry>,
        mods: List<ModDescInfo>,
        registeredRaw: Set<String>,
        runtimeHits: List<RuntimeHit>,
        luaScripts: List<LuaScriptInfo>
    ): String {

        val mapTargets =
            registeredRaw
                .map {
                    resolveCatalogStorePath(
                        it
                    ).lowercase(
                        Locale.US
                    )
                }
                .toSet()

        val entryByLower =
            entries.asSequence()
                .filterNot {
                    it.isDirectory
                }
                .associateBy {

                    normalize(
                        it.name
                    ).lowercase(
                        Locale.US
                    )
                }

        fun runtimeHas(
            term: String
        ): Boolean {

            return runtimeHits.any {

                it.term.equals(
                    term,
                    true
                ) &&
                    (
                        it.sourceKind == "DEX" ||
                            it.sourceKind == "NATIVE" ||
                            it.sourceKind == "LUA"
                        )
            }
        }

        val hasLoadMod =
            runtimeHas(
                "loadMod"
            ) ||
                runtimeHas(
                    "loadMods"
                )

        val hasModDescNative =
            runtimeHits.any {

                it.term.equals(
                    "modDesc.xml",
                    true
                ) &&
                    it.sourceKind == "NATIVE"
            }

        val hasVehicleTypesRuntime =
            runtimeHas(
                "vehicleTypes"
            ) ||
                runtimeHas(
                    "registerVehicleType"
                )

        val hasSpecializationsRuntime =
            runtimeHas(
                "specializations"
            ) ||
                runtimeHas(
                    "registerSpecialization"
                ) ||
                runtimeHas(
                    "SpecializationUtil"
                )

        val hasCurrentModContext =
            runtimeHas(
                "currentModName"
            ) ||
                runtimeHas(
                    "currentModDirectory"
                ) ||
                runtimeHas(
                    "modDirectory"
                ) ||
                runtimeHas(
                    "g_modManager"
                )

        val hasExternalDirectoryRuntime =
            runtimeHas(
                "modsDirectory"
            ) ||
                runtimeHas(
                    "modsFolder"
                ) ||
                runtimeHas(
                    "getModDirectory"
                )

        val hasZipRuntime =
            runtimeHas(
                "zipFile"
            ) ||
                runtimeHas(
                    "ZipFile"
                )

        return buildString {

            appendLine(
                "--- MOD LOADER FORENSICS v3.5 ---"
            )

            appendLine(
                "Evidências de loader interno:"
            )

            appendLine(
                "  loadMod/loadMods em runtime: " +
                    if (
                        hasLoadMod
                    ) {
                        "SIM"
                    } else {
                        "NÃO"
                    }
            )

            appendLine(
                "  modDesc.xml em lib nativa: " +
                    if (
                        hasModDescNative
                    ) {
                        "SIM"
                    } else {
                        "NÃO"
                    }
            )

            appendLine(
                "  vehicleTypes/registro em runtime: " +
                    if (
                        hasVehicleTypesRuntime
                    ) {
                        "SIM"
                    } else {
                        "NÃO"
                    }
            )

            appendLine(
                "  specializations/registro em runtime: " +
                    if (
                        hasSpecializationsRuntime
                    ) {
                        "SIM"
                    } else {
                        "NÃO"
                    }
            )

            appendLine(
                "  contexto de mod atual/diretório: " +
                    if (
                        hasCurrentModContext
                    ) {
                        "SIM"
                    } else {
                        "NÃO"
                    }
            )

            appendLine(
                "  pasta interna assets/data/mods/: " +
                    if (
                        mods.isNotEmpty()
                    ) {
                        "SIM (${mods.size} modDesc)"
                    } else {
                        "NÃO"
                    }
            )

            appendLine()

            appendLine(
                "Evidências de mods externos/ZIP:"
            )

            appendLine(
                "  diretório externo de mods em runtime: " +
                    if (
                        hasExternalDirectoryRuntime
                    ) {
                        "SIM"
                    } else {
                        "NÃO"
                    }
            )

            appendLine(
                "  leitura ZIP em runtime: " +
                    if (
                        hasZipRuntime
                    ) {
                        "SIM"
                    } else {
                        "NÃO"
                    }
            )

            appendLine(
                "  conclusão externa: " +
                    if (
                        hasExternalDirectoryRuntime &&
                        hasZipRuntime
                    ) {

                        "há indício de carregamento externo; " +
                            "ainda precisa confirmar o caminho e o fluxo de descoberta."

                    } else {

                        "NÃO comprovado nesta build; " +
                            "os mods detectados estão incorporados dentro do APK."
                    }
            )

            appendLine()

            appendLine(
                "Registro por mod:"
            )

            mods.forEach { mod ->

                val modTargets =
                    mod.storeItems.map {

                        resolveModStorePath(
                            mod,
                            it
                        )
                    }

                val alsoInMap =
                    modTargets.count {

                        mapTargets.contains(
                            it.lowercase(
                                Locale.US
                            )
                        )
                    }

                val onlyModDesc =
                    modTargets.size -
                        alsoInMap

                val mode =
                    when {

                        modTargets.isEmpty() ->
                            "SEM_STOREITEMS_MODDESC"

                        alsoInMap ==
                            modTargets.size &&
                            modTargets.isNotEmpty() ->
                            "MODDESC+MAPA"

                        alsoInMap > 0 ->
                            "HÍBRIDO"

                        else ->
                            "MODDESC"
                    }

                val scriptsInFolder =
                    luaScripts.filter {

                        it.modFolder?.equals(
                            mod.folder,
                            true
                        ) == true
                    }

                val referencedScripts =
                    scriptsInFolder.count {
                        it.referencedByModDesc
                    }

                appendLine(
                    "  • " +
                        "${mod.title ?: mod.folder.substringAfterLast('/')}: " +
                        "modo=$mode | " +
                        "modDesc=${modTargets.size} | " +
                        "tambémMapa=$alsoInMap | " +
                        "sóModDesc=$onlyModDesc | " +
                        "Lua=${scriptsInFolder.size}/ref=$referencedScripts"
                )

                if (
                    mod.vehicleTypes.isNotEmpty()
                ) {

                    mod.vehicleTypes.forEach { custom ->

                        var usedBy = 0

                        val candidateXmls =
                            entries.asSequence()

                                .filterNot {
                                    it.isDirectory
                                }

                                .filter {

                                    val p =
                                        normalize(
                                            it.name
                                        )

                                    p.startsWith(
                                        mod.folder + "/",
                                        true
                                    ) &&
                                        p.endsWith(
                                            ".xml",
                                            true
                                        )
                                }

                                .toList()

                        for (
                            e in candidateXmls
                        ) {

                            val text =
                                readText(
                                    zip,
                                    e
                                )
                                    ?: continue

                            if (
                                extractVehicleType(
                                    text
                                )?.equals(
                                    custom.name,
                                    true
                                ) == true
                            ) {
                                usedBy++
                            }
                        }

                        appendLine(
                            "      vehicleType ${custom.name}: " +
                                "parent=${custom.parent ?: "?"} | " +
                                "usadoPorXml=$usedBy | " +
                                "specs=${custom.specializations.size}"
                        )
                    }
                }

                if (
                    mod.extraSources.isNotEmpty()
                ) {

                    mod.extraSources.forEach { source ->

                        val target =
                            resolveModStorePath(
                                mod,
                                source
                            ).lowercase(
                                Locale.US
                            )

                        appendLine(
                            "      extraSource: $source -> " +
                                if (
                                    entryByLower.containsKey(
                                        target
                                    )
                                ) {
                                    "OK"
                                } else {
                                    "AUSENTE/ENGINE"
                                }
                        )
                    }
                }
            }

            appendLine()

            appendLine(
                "Interpretação:"
            )

            if (
                hasLoadMod &&
                hasModDescNative &&
                hasVehicleTypesRuntime
            ) {

                appendLine(
                    "  • Loader de mods é uma capacidade real desta build: " +
                        "há descoberta/uso de modDesc e vehicleTypes em runtime."
                )

            } else {

                appendLine(
                    "  • Há peças do sistema de mods, " +
                        "mas o loader completo não ficou comprovado apenas por assinaturas ASCII."
                )
            }

            appendLine(
                "  • vehicleType declarado no modDesc só deve ser tratado como ativo " +
                    "quando usadoPorXml > 0 ou houver outra ligação comprovada."
            )

            appendLine(
                "  • Registro MODDESC sem equivalente no storeItems do mapa é forte evidência " +
                    "de que o modDesc participa do catálogo/carregamento."
            )
        }.trimEnd()
    }

    // ============================================================
    // MOD SUMMARY
    // ============================================================

    private fun summarizeMods(
        mods: List<ModDescInfo>,
        namesLower: Set<String>
    ): String {

        return buildString {

            appendLine(
                "--- SISTEMA DE MODS / MODDESC ---"
            )

            appendLine(
                "modDesc.xml detectados: ${mods.size}"
            )

            if (
                mods.isEmpty()
            ) {

                appendLine(
                    "Nenhum modDesc.xml foi localizado."
                )

                return@buildString
            }

            mods.forEachIndexed { index, mod ->

                appendLine()

                appendLine(
                    "MOD ${index + 1}: " +
                        (
                            mod.title
                                ?: mod.folder.substringAfterLast('/')
                            )
                )

                appendLine(
                    "  pasta: ${mod.folder}"
                )

                appendLine(
                    "  modDesc: ${mod.path}"
                )

                mod.author?.let {
                    appendLine(
                        "  autor: $it"
                    )
                }

                mod.version?.let {
                    appendLine(
                        "  versão: $it"
                    )
                }

                mod.descVersion?.let {
                    appendLine(
                        "  descVersion: $it"
                    )
                }

                if (
                    mod.jointTypes.isNotEmpty()
                ) {

                    appendLine(
                        "  jointTypes: " +
                            mod.jointTypes.joinToString(
                                ", "
                            )
                    )
                }

                if (
                    mod.customSpecializations.isNotEmpty()
                ) {

                    appendLine(
                        "  specializations customizadas:"
                    )

                    mod.customSpecializations.forEach { spec ->

                        append(
                            "    • ${spec.name}"
                        )

                        spec.className?.let {

                            append(
                                " | class=$it"
                            )
                        }

                        spec.filename?.let { file ->

                            val target =
                                resolveModStorePath(
                                    mod,
                                    file
                                )

                            val exists =
                                file.startsWith(
                                    "$",
                                    true
                                ) ||
                                    namesLower.contains(
                                        target.lowercase(
                                            Locale.US
                                        )
                                    )

                            append(
                                " | file=$file | arquivo=" +
                                    if (
                                        exists
                                    ) {
                                        "OK/ENGINE"
                                    } else {
                                        "AUSENTE"
                                    }
                            )
                        }

                        appendLine()
                    }
                }

                if (
                    mod.vehicleTypes.isNotEmpty()
                ) {

                    appendLine(
                        "  vehicleTypes:"
                    )

                    mod.vehicleTypes.forEach { type ->

                        append(
                            "    • ${type.name}"
                        )

                        type.parent?.let {

                            append(
                                " | parent=$it"
                            )
                        }

                        type.className?.let {

                            append(
                                " | class=$it"
                            )
                        }

                        type.filename?.let {

                            append(
                                " | file=$it"
                            )
                        }

                        if (
                            type.specializations.isNotEmpty()
                        ) {

                            append(
                                " | specs=" +
                                    type.specializations.joinToString(
                                        ","
                                    )
                            )
                        }

                        appendLine()
                    }
                }

                if (
                    mod.extraSources.isNotEmpty()
                ) {

                    appendLine(
                        "  extraSourceFiles:"
                    )

                    mod.extraSources.forEach { file ->

                        val target =
                            resolveModStorePath(
                                mod,
                                file
                            )

                        val exists =
                            file.startsWith(
                                "$",
                                true
                            ) ||
                                namesLower.contains(
                                    target.lowercase(
                                        Locale.US
                                    )
                                )

                        appendLine(
                            "    • $file -> " +
                                if (
                                    exists
                                ) {
                                    "OK/ENGINE"
                                } else {
                                    "AUSENTE"
                                }
                        )
                    }
                }

                if (
                    mod.mapConfigs.isNotEmpty()
                ) {

                    appendLine(
                        "  mapas:"
                    )

                    mod.mapConfigs.forEach { file ->

                        val target =
                            resolveModStorePath(
                                mod,
                                file
                            )

                        val exists =
                            namesLower.contains(
                                target.lowercase(
                                    Locale.US
                                )
                            )

                        appendLine(
                            "    • $file -> " +
                                if (
                                    exists
                                ) {
                                    "OK"
                                } else {
                                    "AUSENTE"
                                }
                        )
                    }
                }

                if (
                    mod.dependencies.isNotEmpty()
                ) {

                    appendLine(
                        "  dependências: " +
                            mod.dependencies.joinToString(
                                ", "
                            )
                    )
                }

                if (
                    mod.storeItems.isNotEmpty()
                ) {

                    appendLine(
                        "  storeItems (${mod.storeItems.size}):"
                    )

                    mod.storeItems.take(
                        10
                    ).forEach { item ->

                        val target =
                            resolveModStorePath(
                                mod,
                                item
                            )

                        val exists =
                            namesLower.contains(
                                target.lowercase(
                                    Locale.US
                                )
                            )

                        appendLine(
                            "    • $item -> " +
                                if (
                                    exists
                                ) {
                                    "OK"
                                } else {
                                    "AUSENTE"
                                }
                        )
                    }

                    if (
                        mod.storeItems.size > 10
                    ) {

                        appendLine(
                            "    • ...mais ${mod.storeItems.size - 10}"
                        )
                    }
                }

                val interestingL10n =
                    mod.l10nKeys.filter {

                        it.contains(
                            "hook",
                            true
                        ) ||
                            it.contains(
                                "container",
                                true
                            ) ||
                            it.contains(
                                "attach",
                                true
                            )
                    }

                if (
                    interestingL10n.isNotEmpty()
                ) {

                    appendLine(
                        "  l10n relevante: " +
                            interestingL10n
                                .take(
                                    12
                                )
                                .joinToString(
                                    ", "
                                )
                    )
                }
            }
        }.trimEnd()
    }

    // ============================================================
    // APK REFERENCE
    // ============================================================

    private fun resolveApkReference(
        rawValue: String,
        sourcePath: String
    ): String? {

        var raw =
            rawValue.trim()
                .replace(
                    '\\',
                    '/'
                )

        if (
            raw.isBlank() ||
            raw.startsWith(
                "\$dataS",
                true
            )
        ) {
            return null
        }

        if (
            raw.startsWith(
                "\$data/",
                true
            )
        ) {

            raw =
                "assets/" +
                    raw.substring(1)
        }

        if (
            raw.startsWith(
                "\$shared/",
                true
            )
        ) {
            raw =
                "assets/data/shared/" +
                    raw.substring("\$shared/".length)
        }

        if (
            raw.startsWith(
                "assets/",
                true
            )
        ) {

            return resolveDots(
                raw
            )
        }

        if (
            raw.startsWith(
                "data/",
                true
            )
        ) {

            return resolveDots(
                "assets/$raw"
            )
        }

        val base =
            normalize(
                sourcePath
            ).substringBeforeLast(
                '/',
                ""
            )

        return resolveDots(
            if (
                base.isBlank()
            ) {
                raw
            } else {
                "$base/$raw"
            }
        )
    }

    // ============================================================
    // SOURCE KIND
    // ============================================================

    private fun sourceKind(
        path: String
    ): String {

        val lower =
            path.lowercase(
                Locale.US
            )

        return when {

            lower.endsWith(".dex") ->
                "DEX"

            lower.endsWith(".so") ->
                "NATIVE"

            lower.endsWith(".lua") ->
                "LUA"

            lower.endsWith(".xml") ->
                "XML"

            lower.endsWith(".json") ->
                "JSON"

            lower.endsWith(".txt") ->
                "TEXT"

            else ->
                "OTHER"
        }
    }

    private fun shouldRuntimeScan(
        path: String
    ): Boolean {

        val lower =
            path.lowercase(
                Locale.US
            )

        return lower.endsWith(".dex") ||
            lower.endsWith(".so") ||
            lower.endsWith(".lua") ||
            lower.endsWith(".xml") ||
            lower.endsWith(".json") ||
            lower.endsWith(".txt")
    }

    // ============================================================
    // BYTE SCANNER
    // ============================================================

    private fun scanStreamForTerms(
        input: InputStream,
        terms: List<String>
    ): Set<String> {

        if (
            terms.isEmpty()
        ) {
            return emptySet()
        }

        val needles =
            terms.associateWith {

                it.toByteArray(
                    Charsets.UTF_8
                )
            }

        val maxNeedle =
            needles.values.maxOf {
                it.size
            }

        val found =
            LinkedHashSet<String>()

        val buffer =
            ByteArray(
                SCAN_BUFFER_SIZE
            )

        var carry =
            ByteArray(0)

        BufferedInputStream(
            input,
            SCAN_BUFFER_SIZE
        ).use { bis ->

            while (true) {

                val read =
                    bis.read(
                        buffer
                    )

                if (
                    read < 0
                ) {
                    break
                }

                if (
                    read == 0
                ) {
                    continue
                }

                val data =
                    ByteArray(
                        carry.size + read
                    )

                if (
                    carry.isNotEmpty()
                ) {

                    System.arraycopy(
                        carry,
                        0,
                        data,
                        0,
                        carry.size
                    )
                }

                System.arraycopy(
                    buffer,
                    0,
                    data,
                    carry.size,
                    read
                )

                needles.forEach { (term, needle) ->

                    if (
                        term !in found &&
                        indexOf(
                            data,
                            needle
                        ) >= 0
                    ) {

                        found.add(
                            term
                        )
                    }
                }

                if (
                    found.size ==
                    needles.size
                ) {
                    break
                }

                val keep =
                    minOf(
                        maxNeedle - 1,
                        data.size
                    )

                carry =
                    if (
                        keep > 0
                    ) {

                        data.copyOfRange(
                            data.size - keep,
                            data.size
                        )

                    } else {

                        ByteArray(0)
                    }
            }
        }

        return found
    }

    private fun indexOf(
        data: ByteArray,
        needle: ByteArray
    ): Int {

        if (
            needle.isEmpty()
        ) {
            return 0
        }

        if (
            needle.size >
            data.size
        ) {
            return -1
        }

        val last =
            data.size -
                needle.size

        var i = 0

        while (
            i <= last
        ) {

            var j = 0

            while (
                j < needle.size &&
                data[i + j] ==
                needle[j]
            ) {
                j++
            }

            if (
                j ==
                needle.size
            ) {
                return i
            }

            i++
        }

        return -1
    }

    // ============================================================
    // RUNTIME SCAN
    // ============================================================

    private fun scanRuntimeCapabilities(
        zip: ZipFile,
        entries: List<ZipEntry>,
        progress: (Int, String) -> Unit
    ): Pair<List<RuntimeHit>, Map<String, Boolean>> {

        val hits =
            ArrayList<RuntimeHit>()

        val l10nStatus =
            LinkedHashMap<String, Boolean>()

        l10nTerms.forEach {

            l10nStatus[it] =
                false
        }

        val scanEntries =
            entries.filter { entry ->

                !entry.isDirectory &&
                    shouldRuntimeScan(
                        normalize(
                            entry.name
                        )
                    )
            }

        scanEntries.forEachIndexed { index, entry ->

            val path =
                normalize(
                    entry.name
                )

            val kind =
                sourceKind(
                    path
                )

            try {

                val terms =
                    ArrayList<String>()

                terms.addAll(
                    runtimeTerms
                )

                if (
                    kind == "XML" ||
                    kind == "LUA" ||
                    kind == "JSON" ||
                    kind == "TEXT"
                ) {

                    terms.addAll(
                        l10nTerms
                    )
                }

                val found =
                    zip.getInputStream(
                        entry
                    ).use {

                        scanStreamForTerms(
                            it,
                            terms
                        )
                    }

                found.forEach { term ->

                    if (
                        term in l10nTerms
                    ) {

                        l10nStatus[term] =
                            true

                    } else {

                        hits.add(
                            RuntimeHit(
                                term = term,
                                path = path,
                                sourceKind = kind
                            )
                        )
                    }
                }

            } catch (_: Exception) {

                // Scanner diagnóstico.
            }

            if (
                index % 20 == 0 ||
                index ==
                scanEntries.lastIndex
            ) {

                progress(
                    75 +
                        (
                            (index + 1) *
                                20 /
                                maxOf(
                                    1,
                                    scanEntries.size
                                )
                            ),

                    "Runtime scan: " +
                        path.substringAfterLast('/')
                )
            }
        }

        return Pair(
            hits,
            l10nStatus
        )
    }

    // ============================================================
    // RUNTIME SUMMARY
    // ============================================================

    private fun summarizeRuntimeHits(
        hits: List<RuntimeHit>
    ): String {

        if (
            hits.isEmpty()
        ) {

            return buildString {

                appendLine(
                    "--- RUNTIME / SPECIALIZATIONS ---"
                )

                appendLine(
                    "Nenhuma assinatura HookLift/dynamicMount encontrada nos arquivos examinados."
                )

                appendLine(
                    "Isso não prova ausência absoluta no executável."
                )
            }.trimEnd()
        }

        val grouped =
            hits.groupBy {
                it.term
            }

        return buildString {

            appendLine(
                "--- RUNTIME / SPECIALIZATIONS ---"
            )

            runtimeTerms
                .distinct()
                .forEach { term ->

                    val matches =
                        grouped[term]
                            .orEmpty()

                    if (
                        matches.isEmpty()
                    ) {
                        return@forEach
                    }

                    val runtime =
                        matches.filter {

                            it.sourceKind == "DEX" ||
                                it.sourceKind == "NATIVE" ||
                                it.sourceKind == "LUA"
                        }

                    val dataOnly =
                        matches.filter {

                            it.sourceKind == "XML" ||
                                it.sourceKind == "JSON" ||
                                it.sourceKind == "TEXT"
                        }

                    appendLine(
                        "$term:"
                    )

                    appendLine(
                        "  runtime=" +
                            if (
                                runtime.isNotEmpty()
                            ) {
                                "SIM"
                            } else {
                                "NÃO"
                            } +
                            " | dados/XML=" +
                            if (
                                dataOnly.isNotEmpty()
                            ) {
                                "SIM"
                            } else {
                                "NÃO"
                            }
                    )

                    matches
                        .distinctBy {
                            it.path
                        }
                        .take(
                            8
                        )
                        .forEach { hit ->

                            appendLine(
                                "  • [${hit.sourceKind}] ${hit.path}"
                            )
                        }

                    if (
                        matches
                            .map {
                                it.path
                            }
                            .distinct()
                            .size > 8
                    ) {

                        appendLine(
                            "  • ...mais ocorrências omitidas"
                        )
                    }
                }

            val runtimeTermsFound =
                hits.filter {

                    it.sourceKind == "DEX" ||
                        it.sourceKind == "NATIVE" ||
                        it.sourceKind == "LUA"

                }.map {

                    it.term.lowercase(
                        Locale.US
                    )

                }.toSet()

            appendLine()

            appendLine(
                "Leitura técnica:"
            )

            if (
                runtimeTermsFound.any {
                    it.contains(
                        "hooklifttrailer"
                    )
                } &&
                runtimeTermsFound.any {
                    it.contains(
                        "hookliftcontainer"
                    )
                }
            ) {

                appendLine(
                    "  • Existem assinaturas HookLift em código/script de runtime."
                )

            } else if (
                hits.any {

                    it.term.contains(
                        "hookLift",
                        true
                    )

                } &&
                runtimeTermsFound.none {

                    it.contains(
                        "hooklift"
                    )
                }
            ) {

                appendLine(
                    "  • HookLift aparece em dados/XML, mas não como string ASCII em DEX/SO/Lua."
                )

                val hasLoadModRuntime =
                    hits.any {

                        it.term.equals(
                            "loadMod",
                            true
                        ) &&
                            (
                                it.sourceKind == "DEX" ||
                                    it.sourceKind == "NATIVE"
                                )
                    }

                val hasModDescNative =
                    hits.any {

                        it.term.equals(
                            "modDesc.xml",
                            true
                        ) &&
                            it.sourceKind == "NATIVE"
                    }

                val hasVehicleTypesRuntime =
                    hits.any {

                        it.term.equals(
                            "vehicleTypes",
                            true
                        ) &&
                            (
                                it.sourceKind == "DEX" ||
                                    it.sourceKind == "NATIVE" ||
                                    it.sourceKind == "LUA"
                                )
                    }

                if (
                    hasLoadModRuntime ||
                    hasModDescNative ||
                    hasVehicleTypesRuntime
                ) {

                    appendLine(
                        "  • Camada de mod loader detectada: " +
                            "loadMod=${if (hasLoadModRuntime) "SIM" else "NÃO"}, " +
                            "modDesc em nativo=${if (hasModDescNative) "SIM" else "NÃO"}, " +
                            "vehicleTypes runtime=${if (hasVehicleTypesRuntime) "SIM" else "NÃO"}."
                    )
                }

            } else {

                appendLine(
                    "  • Resultado misto/incompleto."
                )
            }
        }.trimEnd()
    }

    // ============================================================
    // ZIP32 / APK PREFLIGHT
    // ============================================================

    private fun u16le(
        raf: RandomAccessFile
    ): Int {

        val b0 =
            raf.readUnsignedByte()

        val b1 =
            raf.readUnsignedByte()

        return b0 or
            (b1 shl 8)
    }

    private fun u32le(
        raf: RandomAccessFile
    ): Long {

        val b0 =
            raf.readUnsignedByte()
                .toLong()

        val b1 =
            raf.readUnsignedByte()
                .toLong()

        val b2 =
            raf.readUnsignedByte()
                .toLong()

        val b3 =
            raf.readUnsignedByte()
                .toLong()

        return b0 or
            (b1 shl 8) or
            (b2 shl 16) or
            (b3 shl 24)
    }

    private fun findEocd(
        raf: RandomAccessFile
    ): Long {

        val length =
            raf.length()

        val min =
            maxOf(
                0L,
                length - 65557L
            )

        var pos =
            length - 22L

        while (
            pos >= min
        ) {

            raf.seek(
                pos
            )

            if (
                u32le(
                    raf
                ) == 0x06054b50L
            ) {
                return pos
            }

            pos--
        }

        return -1L
    }

    private fun readCentralDirectory(
        apk: File
    ): Pair<List<CentralEntryInfo>, List<String>> {

        val notes =
            ArrayList<String>()

        return RandomAccessFile(
            apk,
            "r"
        ).use { raf ->

            val eocd =
                findEocd(
                    raf
                )

            if (
                eocd < 0L
            ) {

                return@use emptyList<CentralEntryInfo>() to
                    listOf(
                        "EOCD ZIP não encontrado."
                    )
            }

            raf.seek(
                eocd + 8L
            )

            val entriesOnDisk =
                u16le(
                    raf
                )

            val totalEntries =
                u16le(
                    raf
                )

            val centralSize =
                u32le(
                    raf
                )

            val centralOffset =
                u32le(
                    raf
                )

            if (
                entriesOnDisk == 0xffff ||
                totalEntries == 0xffff ||
                centralSize == 0xffffffffL ||
                centralOffset == 0xffffffffL
            ) {

                notes.add(
                    "Marcadores ZIP64 detectados no EOCD."
                )

                return@use emptyList<CentralEntryInfo>() to
                    notes
            }

            notes.add(
                "EOCD em $eocd; centralDir offset=$centralOffset " +
                    "size=$centralSize entradas=$totalEntries."
            )

            if (
                centralOffset +
                centralSize >
                raf.length()
            ) {

                notes.add(
                    "Diretório central aponta para fora do arquivo."
                )

                return@use emptyList<CentralEntryInfo>() to
                    notes
            }

            val result =
                ArrayList<CentralEntryInfo>(
                    totalEntries
                )

            raf.seek(
                centralOffset
            )

            repeat(
                totalEntries
            ) {

                val sig =
                    u32le(
                        raf
                    )

                if (
                    sig !=
                    0x02014b50L
                ) {

                    notes.add(
                        "Assinatura inválida no diretório central " +
                            "na entrada ${result.size + 1}."
                    )

                    return@repeat
                }

                raf.skipBytes(
                    4
                )

                val flags =
                    u16le(
                        raf
                    )

                val method =
                    u16le(
                        raf
                    )

                raf.skipBytes(
                    4
                )

                raf.skipBytes(
                    4
                )

                val compressed =
                    u32le(
                        raf
                    )

                val original =
                    u32le(
                        raf
                    )

                val nameLen =
                    u16le(
                        raf
                    )

                val extraLen =
                    u16le(
                        raf
                    )

                val commentLen =
                    u16le(
                        raf
                    )

                raf.skipBytes(
                    8
                )

                val localOffset =
                    u32le(
                        raf
                    )

                val nameBytes =
                    ByteArray(
                        nameLen
                    )

                raf.readFully(
                    nameBytes
                )

                val utf8 =
                    flags and
                        0x0800 != 0

                val name =
                    String(
                        nameBytes,

                        if (
                            utf8
                        ) {
                            Charsets.UTF_8
                        } else {
                            Charsets.ISO_8859_1
                        }
                    )

                raf.skipBytes(
                    extraLen +
                        commentLen
                )

                result.add(
                    CentralEntryInfo(
                        name =
                            normalize(
                                name
                            ),

                        localHeaderOffset =
                            localOffset,

                        method =
                            method,

                        compressedSize =
                            compressed,

                        uncompressedSize =
                            original
                    )
                )
            }

            result to notes
        }
    }

    private fun localDataOffset(
        apk: File,
        central: CentralEntryInfo
    ): Long {

        return RandomAccessFile(
            apk,
            "r"
        ).use { raf ->

            raf.seek(
                central.localHeaderOffset
            )

            if (
                u32le(
                    raf
                ) !=
                0x04034b50L
            ) {

                return@use -1L
            }

            raf.skipBytes(
                22
            )

            val nameLen =
                u16le(
                    raf
                )

            val extraLen =
                u16le(
                    raf
                )

            central.localHeaderOffset +
                30L +
                nameLen +
                extraLen
        }
    }

    private fun runApkPreflight(
        apk: File
    ): ApkPreflight {

        val fatal =
            ArrayList<String>()

        val warnings =
            ArrayList<String>()

        val details =
            ArrayList<String>()

        val length =
            apk.length()

        details.add(
            "Tamanho: $length bytes (" +
                String.format(
                    Locale.US,
                    "%.2f",
                    length /
                        1073741824.0
                ) +
                " GiB)."
        )

        if (
            length >=
            0x1_0000_0000L
        ) {

            fatal.add(
                "APK possui 4 GiB ou mais; " +
                    "a saída ultrapassa ZIP32 e exigiria ZIP64."
            )

        } else if (
            length >=
            3L *
            1024L *
            1024L *
            1024L
        ) {

            warnings.add(
                "APK acima de 3 GiB: próximo do limite ZIP32 de 4 GiB."
            )
        }

        val centralResult =
            try {

                readCentralDirectory(
                    apk
                )

            } catch (t: Throwable) {

                fatal.add(
                    "Falha ao ler diretório central ZIP: " +
                        (
                            t.message
                                ?: t.javaClass.simpleName
                            )
                )

                emptyList<CentralEntryInfo>() to
                    emptyList()
            }

        val central =
            centralResult.first

        val centralNotes =
            centralResult.second

        details.addAll(
            centralNotes
        )

        if (
            centralNotes.any {

                it.contains(
                    "ZIP64",
                    true
                )
            }
        ) {

            fatal.add(
                "ZIP64 detectado. O motor atual trabalha em ZIP32."
            )
        }

        if (
            central.isEmpty() &&
            fatal.isEmpty()
        ) {

            fatal.add(
                "Diretório central não pôde ser enumerado."
            )
        }

        try {

            ZipFile(
                apk
            ).use { zip ->

                val entries =
                    zip.entries()
                        .asSequence()
                        .toList()

                details.add(
                    "ZipFile abriu ${entries.size} entradas."
                )

                val lower =
                    HashSet<String>()

                entries.forEach { entry ->

                    val normalized =
                        normalize(
                            entry.name
                        ).lowercase(
                            Locale.US
                        )

                    if (
                        !lower.add(
                            normalized
                        )
                    ) {

                        fatal.add(
                            "Entrada duplicada ignorando maiúsculas/minúsculas: ${entry.name}"
                        )
                    }
                }

                fun requireEntry(
                    name: String
                ): ZipEntry? {

                    val found =
                        entries.firstOrNull {

                            normalize(
                                it.name
                            ).equals(
                                name,
                                true
                            )
                        }

                    if (
                        found == null
                    ) {

                        fatal.add(
                            "$name ausente."
                        )
                    }

                    return found
                }

                val manifest =
                    requireEntry(
                        "AndroidManifest.xml"
                    )

                val arsc =
                    requireEntry(
                        "resources.arsc"
                    )

                val dex =
                    requireEntry(
                        "classes.dex"
                    )

                if (
                    manifest != null
                ) {

                    if (
                        manifest.size <= 0L
                    ) {

                        fatal.add(
                            "AndroidManifest.xml está vazio."
                        )

                    } else {

                        val head =
                            zip.getInputStream(
                                manifest
                            ).use { input ->

                                ByteArray(
                                    4
                                ).also {

                                    input.read(
                                        it
                                    )
                                }
                            }

                        val binaryXml =
                            head.size >= 4 &&
                                head[0].toInt() and 0xff == 0x03 &&
                                head[1].toInt() and 0xff == 0x00 &&
                                head[2].toInt() and 0xff == 0x08 &&
                                head[3].toInt() and 0xff == 0x00

                        if (
                            !binaryXml
                        ) {

                            warnings.add(
                                "AndroidManifest.xml não começa com o cabeçalho binário Android esperado."
                            )
                        }
                    }
                }

                if (
                    dex != null &&
                    dex.size <= 0L
                ) {

                    fatal.add(
                        "classes.dex está vazio."
                    )
                }

                if (
                    arsc != null
                ) {

                    if (
                        arsc.method !=
                        ZipEntry.STORED
                    ) {

                        fatal.add(
                            "resources.arsc está comprimido; deve permanecer STORED."
                        )
                    }

                    val c =
                        central.firstOrNull {

                            it.name.equals(
                                "resources.arsc",
                                true
                            )
                        }

                    if (
                        c != null
                    ) {

                        val off =
                            localDataOffset(
                                apk,
                                c
                            )

                        details.add(
                            "resources.arsc dataOffset=$off (" +
                                if (
                                    off >= 0L &&
                                    off % 4L == 0L
                                ) {
                                    "alinhado"
                                } else {
                                    "NÃO alinhado"
                                } +
                                ")."
                        )

                        if (
                            off < 0L ||
                            off % 4L != 0L
                        ) {

                            fatal.add(
                                "resources.arsc não está alinhado em 4 bytes."
                            )
                        }

                    } else {

                        warnings.add(
                            "Não foi possível resolver o offset local de resources.arsc."
                        )
                    }
                }

                val nativeLibs =
                    entries.filter {

                        !it.isDirectory &&
                            normalize(
                                it.name
                            ).startsWith(
                                "lib/",
                                true
                            ) &&
                            it.name.endsWith(
                                ".so",
                                true
                            )
                    }

                details.add(
                    "Bibliotecas nativas .so: ${nativeLibs.size}."
                )

                val signatureEntries =
                    entries.filter {

                        val p =
                            normalize(
                                it.name
                            )

                        p.startsWith(
                            "META-INF/",
                            true
                        ) &&
                            (
                                p.endsWith(
                                    ".RSA",
                                    true
                                ) ||
                                    p.endsWith(
                                        ".DSA",
                                        true
                                    ) ||
                                    p.endsWith(
                                        ".EC",
                                        true
                                    ) ||
                                    p.endsWith(
                                        ".SF",
                                        true
                                    )
                                )
                    }

                details.add(
                    "Entradas de assinatura v1/JAR: ${signatureEntries.size}."
                )

                if (
                    signatureEntries.isEmpty()
                ) {

                    warnings.add(
                        "Nenhuma assinatura v1/JAR encontrada. " +
                            "Isso não prova ausência de assinatura v2/v3."
                    )
                }

                entries
                    .filterNot {
                        it.isDirectory
                    }
                    .take(
                        32
                    )
                    .forEach { entry ->

                        zip.getInputStream(
                            entry
                        ).use { input ->

                            val buf =
                                ByteArray(
                                    8192
                                )

                            input.read(
                                buf
                            )
                        }
                    }
            }

        } catch (t: Throwable) {

            fatal.add(
                "java.util.zip.ZipFile rejeitou o APK: " +
                    (
                        t.message
                            ?: t.javaClass.simpleName
                        )
            )
        }

        return ApkPreflight(
            ok =
                fatal.isEmpty(),

            fatal =
                fatal.distinct(),

            warnings =
                warnings.distinct(),

            details =
                details.distinct()
        )
    }

    fun preflightApk(
        apk: File
    ): Pair<Boolean, String> {

        require(
            apk.isFile &&
                apk.length() > 0L
        ) {
            "APK não encontrado ou vazio."
        }

        val result =
            runApkPreflight(
                apk
            )

        return result.ok to
            result.render()
    }

    // ============================================================
    // APK ANALYSIS
    // ============================================================

    fun analyzeApk(
        apk: File,
        progress: (Int, String) -> Unit = { _, _ -> }
    ): String {

        require(
            apk.isFile &&
                apk.length() > 0L
        ) {
            "APK não encontrado ou vazio."
        }

        progress(
            2,
            "Executando preflight ZIP/APK..."
        )

        val preflight =
            runApkPreflight(
                apk
            )

        progress(
            5,
            "Abrindo APK para análise..."
        )

        return ZipFile(
            apk
        ).use { zip ->

            val entries =
                zip.entries()
                    .asSequence()
                    .toList()

            val names =
                entries.map {

                    normalize(
                        it.name
                    )
                }

            val namesLower =
                names.map {

                    it.lowercase(
                        Locale.US
                    )

                }.toHashSet()

            val realPathByLower =
                names.associateBy {
                    it.lowercase(Locale.US)
                }

            val injectedRoots =
                names.asSequence()

                    .filter {

                        it.startsWith(
                            "assets/fs26modinjector/mods/",
                            true
                        ) &&
                            it.endsWith(
                                ".txt",
                                true
                            )
                    }

                    .map {

                        "assets/data/vehicles/" +
                            it.substringAfterLast('/')
                                .substringBeforeLast('.') +
                            "/"

                    }

                    .map {

                        it.lowercase(
                            Locale.US
                        )
                    }

                    .toSet()

            val registered =
                LinkedHashSet<String>()

            val mods =
                detectMods(
                    zip,
                    entries
                )

            val luaScripts =
                analyzeLuaScripts(
                    zip,
                    entries,
                    mods
                )

            val modStorePaths =
                LinkedHashSet<String>()

            mods.forEach { mod ->

                mod.storeItems.forEach { item ->

                    modStorePaths.add(
                        resolveModStorePath(
                            mod,
                            item
                        )
                    )
                }
            }

            var catalogs = 0

            entries.forEach { entry ->

                val path =
                    normalize(
                        entry.name
                    )

                if (
                    !entry.isDirectory &&
                    path.endsWith(
                        "storeItems.xml",
                        true
                    )
                ) {

                    val content =
                        readText(
                            zip,
                            entry
                        )
                            ?: return@forEach

                    catalogs++

                    Regex(
                        """xmlFilename=["']([^"']+)["']""",
                        RegexOption.IGNORE_CASE
                    ).findAll(
                        content
                    ).map {

                        normalize(
                            it.groupValues[1]
                        )

                    }.forEach {

                        registered.add(
                            it
                        )
                    }
                }
            }

            val registeredResolved = registered.map {
                resolveCatalogStorePath(it)
            }.toSet()

            fun isInjectedPath(path: String): Boolean {
                val lower = path.lowercase(Locale.US)
                return path.startsWith("assets/data/mods/", true) ||
                    injectedRoots.any { lower.startsWith(it) }
            }

            val nativeVehicleTypes = LinkedHashSet<String>()
            val registeredVehicleTypes = LinkedHashSet<String>()

            entries.forEach typeLoop@{ entry ->
                val path = normalize(entry.name)
                if (
                    entry.isDirectory ||
                    !path.endsWith(".xml", true) ||
                    entry.size !in 1L..MAX_TEXT_SIZE
                ) {
                    return@typeLoop
                }

                val xml = readText(zip, entry) ?: return@typeLoop

                if (!isInjectedPath(path)) {
                    extractVehicleType(xml)?.let { nativeVehicleTypes.add(it) }
                }

                if (xml.contains("<vehicleTypes", true)) {
                    Regex(
                        """<type\s+[^>]*\bname\s*=\s*["']([^"']+)["']""",
                        RegexOption.IGNORE_CASE
                    ).findAll(xml).forEach {
                        registeredVehicleTypes.add(it.groupValues[1].trim())
                    }
                }
            }

            mods.flatMap { it.vehicleTypes }
                .mapTo(registeredVehicleTypes) { it.name }

            val allowedVehicleTypes =
                (nativeVehicleTypes + registeredVehicleTypes)
                    .map { it.lowercase(Locale.US) }
                    .toHashSet()

            val activeNativeCategories = LinkedHashSet<String>()
            registeredResolved.forEach activeLoop@{ registeredPath ->
                val real = realPathByLower[registeredPath.lowercase(Locale.US)]
                    ?: return@activeLoop
                if (isInjectedPath(real)) return@activeLoop
                val entry = entries.firstOrNull {
                    normalize(it.name) == real
                } ?: return@activeLoop
                val xml = readText(zip, entry) ?: return@activeLoop
                firstTagText(xml, "category")?.let {
                    activeNativeCategories.add(it.lowercase(Locale.US))
                }
            }

            // "truck" foi confirmado como categoria válida no FS26 mobile.
            val allowedCategoryKeys =
                (activeNativeCategories + setOf("truck", "misc"))
                    .toHashSet()

            progress(
                30,
                "Analisando veículos e dependências..."
            )

            val vehicleLines =
                ArrayList<String>()

            var vehicleCount = 0
            var modVehicleCount = 0
            var nativeVehicleCount = 0

            var modProblemCount = 0
            var modBlockerCount = 0
            var modFunctionalWarningCount = 0
            var modVisualWarningCount = 0
            var nativeWarningCount = 0

            var nativeDormantCount = 0
            var nativeOpaqueResourceCount = 0

            entries.forEachIndexed { index, entry ->

                val path =
                    normalize(
                        entry.name
                    )

                if (
                    entry.isDirectory ||
                    (
                        !path.startsWith(
                            "assets/data/vehicles/",
                            true
                        ) &&
                            !path.startsWith(
                                "assets/data/mods/",
                                true
                            )
                        ) ||
                    !path.endsWith(
                        ".xml",
                        true
                    )
                ) {

                    return@forEachIndexed
                }

                val content =
                    readText(
                        zip,
                        entry
                    )
                        ?: return@forEachIndexed

                if (
                    !Regex(
                        """<vehicle(?:\s|>)""",
                        RegexOption.IGNORE_CASE
                    ).containsMatchIn(
                        content
                    ) ||
                    !Regex(
                        """<storeData(?:\s|>)""",
                        RegexOption.IGNORE_CASE
                    ).containsMatchIn(
                        content
                    )
                ) {

                    return@forEachIndexed
                }

                vehicleCount++

                val pathLower =
                    path.lowercase(
                        Locale.US
                    )

                val isModVehicleForCount =
                    path.startsWith(
                        "assets/data/mods/",
                        true
                    ) ||
                        injectedRoots.any {

                            pathLower.startsWith(
                                it
                            )
                        }

                if (
                    isModVehicleForCount
                ) {
                    modVehicleCount++
                } else {
                    nativeVehicleCount++
                }

                val displayName =
                    Regex(
                        """<name>\s*([^<]+?)\s*</name>""",
                        RegexOption.IGNORE_CASE
                    ).find(
                        content
                    )
                        ?.groupValues
                        ?.getOrNull(1)
                        ?.trim()
                        .orEmpty()
                        .ifBlank {

                            path.substringAfterLast('/')
                        }

                val type =
                    extractVehicleType(
                        content
                    )
                        .orEmpty()
                        .ifBlank {
                            "não informado"
                        }

                val category =
                    Regex(
                        """<category>\s*([^<]+?)\s*</category>""",
                        RegexOption.IGNORE_CASE
                    ).find(
                        content
                    )
                        ?.groupValues
                        ?.getOrNull(1)
                        ?.trim()
                        .orEmpty()
                        .ifBlank {
                            "não informada"
                        }

                val resources =
                    ArrayList<String>()

                if (
                    content.contains(
                        "<hookLiftTrailer",
                        true
                    )
                ) {

                    resources.add(
                        "hookLiftTrailer"
                    )
                }

                if (
                    Regex(
                        """<inputAttacherJoint\s+[^>]*jointType=["']hookLift["']""",
                        RegexOption.IGNORE_CASE
                    ).containsMatchIn(
                        content
                    )
                ) {

                    resources.add(
                        "hookLiftInput"
                    )
                }

                if (
                    content.contains(
                        "<dynamicMountAttacher",
                        true
                    )
                ) {

                    resources.add(
                        "dynamicMountAttacher"
                    )
                }

                if (
                    content.contains(
                        "<dynamicMount",
                        true
                    )
                ) {

                    resources.add(
                        "dynamicMount"
                    )
                }

                val isModVehicle =
                    isModVehicleForCount

                val isRegisteredInMap =
                    registered.any {

                        resolveCatalogStorePath(
                            it
                        ).equals(
                            path,
                            true
                        )
                    }

                val isRegisteredInModDesc =
                    modStorePaths.any {

                        normalize(
                            it
                        ).equals(
                            path,
                            true
                        )
                    }

                val isRegistered =
                    isRegisteredInMap ||
                        isRegisteredInModDesc

                val blockers =
                    LinkedHashSet<String>()

                val functionalWarnings =
                    LinkedHashSet<String>()

                val visualWarnings =
                    LinkedHashSet<String>()

                if (
                    !isRegistered
                ) {

                    if (
                        isModVehicle
                    ) {

                        blockers.add(
                            "não registrado no modDesc/storeItems"
                        )

                    } else {

                        nativeDormantCount++
                    }
                }

                if (isModVehicle) {
                    val typeKey = type.lowercase(Locale.US)
                    if (
                        type != "não informado" &&
                        typeKey !in allowedVehicleTypes
                    ) {
                        blockers.add(
                            "vehicle type desconhecido no runtime: $type"
                        )
                    }

                    val categoryKey = category.lowercase(Locale.US)
                    if (
                        category != "não informada" &&
                        categoryKey !in allowedCategoryKeys
                    ) {
                        functionalWarnings.add(
                            "categoria não observada no catálogo nativo ativo: " +
                                "$category (runtime pode usar misc)"
                        )
                    }
                }

                val i3dRaw =
                    Regex(
                        """<filename(?:\s[^>]*)?>\s*([^<]+?\.i3d)\s*</filename>""",
                        setOf(
                            RegexOption.IGNORE_CASE,
                            RegexOption.DOT_MATCHES_ALL
                        )
                    ).find(
                        content
                    )
                        ?.groupValues
                        ?.getOrNull(1)
                        ?.trim()

                val i3dPath =
                    i3dRaw?.let {

                        resolveApkReference(
                            it,
                            path
                        )
                    }

                val realI3dPath = i3dPath?.let {
                    realPathByLower[it.lowercase(Locale.US)]
                }

                val i3dUsesOpaqueBase = i3dRaw?.let {
                    it.startsWith("\$data/", true) ||
                        it.startsWith("\$dataS/", true) ||
                        it.startsWith("\$shared/", true) ||
                        it.startsWith("\$pdlcdir", true)
                } == true

                if (!i3dRaw.isNullOrBlank() && i3dPath != null) {
                    when {
                        realI3dPath == null -> {
                            if (isModVehicle) {
                                if (!i3dUsesOpaqueBase) {
                                    blockers.add("I3D ausente: $i3dPath")
                                }
                            } else {
                                nativeOpaqueResourceCount++
                            }
                        }

                        realI3dPath != i3dPath && isModVehicle ->
                            blockers.add(
                                "capitalização divergente no I3D: " +
                                    "$i3dPath -> $realI3dPath"
                            )
                    }
                }

                val imageRaw =
                    Regex(
                        """<image>\s*([^<]+?)\s*</image>""",
                        RegexOption.IGNORE_CASE
                    ).find(
                        content
                    )
                        ?.groupValues
                        ?.getOrNull(1)
                        ?.trim()

                val imagePath =
                    imageRaw?.let {

                        resolveApkReference(
                            it,
                            path
                        )
                    }

                if (imagePath != null) {
                    val realImage = realPathByLower[imagePath.lowercase(Locale.US)]
                    val imageUsesOpaqueBase = imageRaw?.let {
                        it.startsWith("\$data/", true) ||
                            it.startsWith("\$dataS/", true) ||
                            it.startsWith("\$shared/", true) ||
                            it.startsWith("\$pdlcdir", true)
                    } == true
                    if (realImage == null) {
                        if (isModVehicle) {
                            if (!imageUsesOpaqueBase) {
                                visualWarnings.add("imagem da loja ausente: $imagePath")
                            }
                        } else {
                            nativeOpaqueResourceCount++
                        }
                    } else if (realImage != imagePath && isModVehicle) {
                        visualWarnings.add(
                            "capitalização divergente na imagem: " +
                                "$imagePath -> $realImage"
                        )
                    }
                }

                if (
                    realI3dPath != null
                ) {

                    val i3dEntry =
                        entries.firstOrNull {

                            normalize(it.name) == realI3dPath
                        }

                    val i3dText =
                        i3dEntry?.let {

                            readText(
                                zip,
                                it
                            )
                        }

                    if (
                        i3dText != null
                    ) {

                        Regex(
                            """filename=["']([^"']+\.i3d\.shapes)["']""",
                            RegexOption.IGNORE_CASE
                        ).findAll(
                            i3dText
                        ).forEach { match ->

                            val shape =
                                resolveApkReference(
                                    match.groupValues[1],
                                    realI3dPath
                                )

                            if (
                                shape != null &&
                                realPathByLower[shape.lowercase(Locale.US)] == null
                            ) {

                                blockers.add(
                                    "shapes ausente: $shape"
                                )
                            } else if (
                                shape != null &&
                                realPathByLower[shape.lowercase(Locale.US)] != shape
                            ) {
                                blockers.add(
                                    "capitalização divergente no shapes: " +
                                        "$shape -> ${realPathByLower[shape.lowercase(Locale.US)]}"
                                )
                            }
                        }
                    }
                }

                if (isModVehicle) {
                    val checkedDependencies = LinkedHashSet<String>()

                    fun checkDependency(referenceValue: String, source: String) {
                        val reference = referenceValue.trim()
                        if (reference.isBlank()) return
                        val opaqueBaseReference =
                            reference.startsWith("\$data/", true) ||
                                reference.startsWith("\$shared/", true)
                        if (
                            reference.startsWith("\$dataS", true) ||
                            reference.startsWith("\$pdlcdir", true)
                        ) {
                            return
                        }
                        if (reference.startsWith("\$moddir", true)) {
                            blockers.add(
                                "referência \$moddir restante após conversão: $reference"
                            )
                            return
                        }

                        val resolved = resolveApkReference(reference, source) ?: return
                        val key = "$source|$resolved".lowercase(Locale.US)
                        if (!checkedDependencies.add(key)) return

                        val lower = resolved.lowercase(Locale.US)
                        val real = realPathByLower[lower]
                        val extension = when {
                            lower.endsWith(".i3d.shapes") -> "i3d.shapes"
                            else -> lower.substringAfterLast('.', "")
                        }
                        val localToInjectedMod = injectedRoots.any {
                            lower.startsWith(it)
                        }

                        val message = if (real == null) {
                            if (opaqueBaseReference) return
                            "dependência ausente: $resolved"
                        } else if (real != resolved) {
                            "capitalização divergente: $resolved -> $real"
                        } else {
                            return
                        }

                        when (extension) {
                            "i3d", "i3d.shapes" -> {
                                if (localToInjectedMod) blockers.add(message)
                                else functionalWarnings.add(message)
                            }

                            "xml", "wav", "ogg", "gls" ->
                                functionalWarnings.add(message)

                            "png", "dds" ->
                                visualWarnings.add(message)

                            else -> functionalWarnings.add(message)
                        }
                    }

                    fun scanDependencies(xmlOrI3d: String, source: String) {
                        Regex(
                            """(?:filename|file|template|image|sound|sample)\s*=\s*["']([^"']+\.(?:i3d\.shapes|i3d|xml|png|dds|wav|ogg|gls))["']|<(?:filename|image)>\s*([^<]+\.(?:i3d\.shapes|i3d|xml|png|dds|wav|ogg|gls))\s*</(?:filename|image)>""",
                            RegexOption.IGNORE_CASE
                        ).findAll(xmlOrI3d).forEach { match ->
                            val reference = match.groupValues.drop(1)
                                .firstOrNull { it.isNotBlank() }
                                .orEmpty()
                            if (
                                source == path &&
                                (
                                    reference.equals(i3dRaw, true) ||
                                        reference.equals(imageRaw, true)
                                    )
                            ) {
                                return@forEach
                            }
                            checkDependency(reference, source)
                        }
                    }

                    scanDependencies(content, path)

                    if (realI3dPath != null) {
                        val i3dEntry = entries.firstOrNull {
                            normalize(it.name) == realI3dPath
                        }
                        val i3dText = i3dEntry?.let { readText(zip, it) }
                        if (i3dText != null) {
                            scanDependencies(i3dText, realI3dPath)
                        }
                    }
                }

                if (
                    isModVehicle
                ) {

                    modBlockerCount += blockers.size
                    modFunctionalWarningCount += functionalWarnings.size
                    modVisualWarningCount += visualWarnings.size
                    modProblemCount +=
                        blockers.size +
                            functionalWarnings.size +
                            visualWarnings.size

                } else {

                    nativeWarningCount +=
                        blockers.size +
                            functionalWarnings.size +
                            visualWarnings.size
                }

                if (
                    isModVehicle ||
                    blockers.isNotEmpty() ||
                    functionalWarnings.isNotEmpty() ||
                    visualWarnings.isNotEmpty()
                ) {

                    val issueParts = ArrayList<String>()
                    blockers.forEach {
                        issueParts.add("BLOQUEIO: $it")
                    }
                    functionalWarnings.forEach {
                        issueParts.add("FUNCIONAL: $it")
                    }
                    visualWarnings.forEach {
                        issueParts.add("VISUAL/LOJA: $it")
                    }

                    vehicleLines.add(
                        "- [" +
                            if (
                                isModVehicle
                            ) {
                                "MOD"
                            } else {
                                "BASE"
                            } +
                            "] $displayName" +
                            " | category=$category" +
                            " | type=$type" +

                            if (
                                resources.isNotEmpty()
                            ) {

                                " | recursos=" +
                                    resources.joinToString(
                                        ","
                                    )

                            } else {

                                ""
                            } +

                            " | " +

                            if (issueParts.isEmpty()) {

                                "OK"

                            } else {

                                issueParts.joinToString(
                                    "; "
                                )
                            }
                    )
                }

                if (
                    index % 100 == 0
                ) {

                    progress(
                        30 +
                            index *
                                40 /
                                maxOf(
                                    1,
                                    entries.size
                                ),

                        "Analisando: " +
                            path.substringAfterLast('/')
                    )
                }
            }

            progress(
                68,
                "Interpretando modDesc.xml, vehicleTypes e specializations..."
            )

            progress(
                72,
                "Procurando HookLift/dynamicMount no runtime..."
            )

            val runtimeResult =
                scanRuntimeCapabilities(
                    zip,
                    entries,
                    progress
                )

            val runtimeHits =
                runtimeResult.first

            val l10nStatus =
                runtimeResult.second

            progress(
                99,
                "Consolidando registros da injeção FS26..."
            )

            progress(
                100,
                "Análise do APK concluída."
            )

            buildString {

                appendLine(
                    "=== ANÁLISE DO APK ==="
                )

                appendLine(
                    "Analyzer: $ANALYZER_VERSION"
                )

                appendLine(
                    "APK: ${apk.name}"
                )

                appendLine(
                    "Arquivos: ${entries.size}"
                )

                appendLine(
                    "Catálogos storeItems.xml: $catalogs"
                )

                appendLine(
                    "Itens registrados nos mapas: ${registered.size}"
                )

                appendLine(
                    "modDesc.xml detectados: ${mods.size}"
                )

                appendLine(
                    "Itens registrados por modDesc: ${modStorePaths.size}"
                )

                appendLine(
                    "Veículos detectados: $vehicleCount"
                )

                appendLine(
                    "  • base: $nativeVehicleCount"
                )

                appendLine(
                    "  • mods: $modVehicleCount"
                )

                appendLine(
                    "Manifestos do injetor FS26: ${injectedRoots.size}"
                )

                appendLine(
                    "Problemas reais nos mods: $modProblemCount"
                )

                appendLine(
                    "  • bloqueadores: $modBlockerCount"
                )

                appendLine(
                    "  • funcionais/dependências: $modFunctionalWarningCount"
                )

                appendLine(
                    "  • visuais/loja: $modVisualWarningCount"
                )

                appendLine(
                    "Veredito dos mods: " +
                        when {
                            modBlockerCount > 0 -> "REPROVADO"
                            modProblemCount > 0 -> "APROVADO COM RESSALVAS"
                            else -> "APROVADO"
                        }
                )

                appendLine(
                    "Avisos da base nativa: $nativeWarningCount"
                )

                appendLine(
                    "Veículos nativos fora do catálogo ativo: $nativeDormantCount"
                )

                appendLine(
                    "Referências nativas opacas da engine: " +
                        nativeOpaqueResourceCount
                )

                appendLine()

                appendLine(
                    preflight.render()
                )

                appendLine()

                appendLine(
                    summarizeMods(
                        mods,
                        namesLower
                    )
                )

                appendLine()

                appendLine(
                    summarizeLuaScripts(
                        luaScripts
                    )
                )

                appendLine()

                appendLine(
                    "--- INJEÇÃO DIRETA FS26 ---"
                )

                appendLine(
                    "Método: assets/data/vehicles + catálogos storeItems + vehicleTypes compatíveis"
                )

                appendLine(
                    "Pacotes externos app_mods/internalMods não fazem parte deste plano."
                )

                if (
                    vehicleLines.isNotEmpty()
                ) {

                    appendLine()

                    appendLine(
                        "--- MODS INJETADOS / ANOMALIAS REAIS ---"
                    )

                    vehicleLines.forEach {

                        appendLine(
                            it
                        )
                    }
                }

                appendLine()

                appendLine(
                    summarizeRuntimeHits(
                        runtimeHits
                    )
                )

                appendLine()

                appendLine(
                    "--- LOCALIZAÇÃO HOOKLIFT ---"
                )

                l10nTerms.forEach { term ->

                    appendLine(
                        "$term: " +
                            if (
                                l10nStatus[term] == true
                            ) {
                                "encontrado"
                            } else {
                                "ausente"
                            }
                    )
                }

                if (
                    l10nStatus.values.any {
                        !it
                    }
                ) {

                    appendLine(
                        "Observação: chave l10n ausente afeta texto/descrição; " +
                            "não prova falha da mecânica."
                    )
                }

                appendLine()

                appendLine(
                    summarizeModLoaderForensics(
                        zip,
                        entries,
                        mods,
                        registered,
                        runtimeHits,
                        luaScripts
                    )
                )
            }.trimEnd()
        }
    }

    // ============================================================
    // MOD ZIP PATH NORMALIZATION
    // ============================================================

    private fun commonRoot(
        paths: List<String>
    ): String {

        if (
            paths.isEmpty() ||
            !paths.first().contains('/')
        ) {
            return ""
        }

        val root =
            paths.first()
                .substringBefore('/') +
                "/"

        return if (
            paths.all {

                it.startsWith(
                    root
                )
            }
        ) {

            root

        } else {

            ""
        }
    }

    private fun cleanModPath(
        path: String,
        root: String
    ): String {

        var clean =
            normalize(
                if (
                    root.isNotEmpty() &&
                    path.startsWith(
                        root
                    )
                ) {

                    path.removePrefix(
                        root
                    )

                } else {

                    path
                }
            )

        if (
            clean.startsWith(
                "assets/",
                true
            )
        ) {

            clean =
                clean.substring(
                    7
                )
        }

        if (
            clean.startsWith(
                "data/vehicles/",
                true
            )
        ) {

            clean =
                clean.substring(
                    "data/vehicles/".length
                )

        } else if (
            clean.startsWith(
                "vehicles/",
                true
            )
        ) {

            clean =
                clean.substring(
                    "vehicles/".length
                )
        }

        return resolveDots(
            clean
        )
    }

    // ============================================================
    // FIND RESOURCE INSIDE MOD
    // ============================================================

    private fun findInMod(
        rawValue: String,
        source: String,
        available: Set<String>
    ): String? {

        var raw =
            rawValue.trim()
                .replace(
                    '\\',
                    '/'
                )

        if (
            raw.isBlank() ||
            raw.startsWith(
                "\$dataS",
                true
            )
        ) {

            return null
        }

        val candidates =
            LinkedHashSet<String>()

        fun addCandidate(
            value: String?
        ) {

            if (
                !value.isNullOrBlank()
            ) {

                candidates.add(
                    resolveDots(
                        normalize(
                            value
                        )
                    )
                )
            }
        }

        val sourceDir =
            normalize(
                source
            ).substringBeforeLast(
                '/',
                ""
            )

        if (
            !raw.startsWith(
                "$",
                true
            ) &&
            !raw.startsWith(
                "data/",
                true
            ) &&
            !raw.startsWith(
                "assets/",
                true
            )
        ) {

            while (
                raw.startsWith("./")
            ) {

                raw =
                    raw.substring(
                        2
                    )
            }

            addCandidate(
                if (
                    sourceDir.isBlank()
                ) {

                    raw

                } else {

                    "$sourceDir/$raw"
                }
            )
        }

        var absolute =
            raw.removePrefix(
                "\$data/"
            )

        if (
            absolute.startsWith(
                "assets/",
                true
            )
        ) {

            absolute =
                absolute.substring(
                    7
                )
        }

        when {

            absolute.startsWith(
                "data/vehicles/",
                true
            ) -> {

                val afterVehicles =
                    absolute.substring(
                        "data/vehicles/".length
                    )

                addCandidate(
                    afterVehicles
                )

                if (
                    afterVehicles.contains('/')
                ) {

                    addCandidate(
                        afterVehicles.substringAfter('/')
                    )
                }
            }

            absolute.startsWith(
                "vehicles/",
                true
            ) -> {

                val afterVehicles =
                    absolute.substring(
                        "vehicles/".length
                    )

                addCandidate(
                    afterVehicles
                )

                if (
                    afterVehicles.contains('/')
                ) {

                    addCandidate(
                        afterVehicles.substringAfter('/')
                    )
                }
            }

            else -> {

                addCandidate(
                    absolute
                )
            }
        }

        candidates.forEach { candidate ->

            available.firstOrNull {

                it.equals(
                    candidate,
                    true
                )

            }?.let {

                return it
            }
        }

        val fileName =
            raw.substringAfterLast('/')
                .lowercase(
                    Locale.US
                )

        val byName =
            available.filter {

                it.substringAfterLast('/')
                    .lowercase(
                        Locale.US
                    ) ==
                    fileName
            }

        byName.singleOrNull()?.let { return it }

        val extension = fileName.substringAfterLast('.', "")
        if (extension == "png" || extension == "dds") {
            val stem = fileName.substringBeforeLast('.', fileName)
            val alternateImages = available.filter { candidate ->
                val candidateName = candidate.substringAfterLast('/')
                    .lowercase(Locale.US)
                val candidateExt = candidateName.substringAfterLast('.', "")
                candidateName.substringBeforeLast('.', candidateName) == stem &&
                    (candidateExt == "png" || candidateExt == "dds")
            }
            alternateImages.singleOrNull()?.let { return it }
        }

        return null
    }

    // ============================================================
    // MOD ANALYZER
    //
    // CORREÇÃO PRINCIPAL:
    //
    // FATAL:
    // - ZIP inseguro
    // - modDesc ausente/ilegível
    // - storeItem declarado inexistente
    // - I3D local explicitamente declarado e inexistente
    // - shapes local explicitamente declarado e inexistente
    //
    // WARNING:
    // - PNG/DDS ausente
    // - WAV/OGG ausente
    // - I3D não identificado
    // - ausência de descVersion
    //
    // INFO:
    // - descVersion diferente de 2
    // - titleId diferente
    // - referência engine/base
    // ============================================================

    fun analyzeMod(
        modZip: File
    ): Pair<Boolean, String> {

        require(
            modZip.isFile &&
                modZip.length() > 0L
        ) {
            "ZIP do mod não encontrado ou vazio."
        }

        return ZipFile(
            modZip
        ).use { zip ->

            val entries =
                zip.entries()
                    .asSequence()
                    .filterNot {
                        it.isDirectory
                    }
                    .toList()

            val rawPaths =
                entries.map {

                    normalize(
                        it.name
                    )
                }

            val root =
                commonRoot(
                    rawPaths
                )

            val cleanByEntry =
                entries.associateWith {

                    cleanModPath(
                        it.name,
                        root
                    )
                }

            val available =
                cleanByEntry.values
                    .toHashSet()

            val problems =
                LinkedHashSet<String>()

            val warnings =
                LinkedHashSet<String>()

            val infos =
                LinkedHashSet<String>()

            // ----------------------------------------------------
            // ZIP SAFETY
            // ----------------------------------------------------

            rawPaths.forEach { rawPath ->

                val raw =
                    rawPath.replace(
                        '\\',
                        '/'
                    )

                if (
                    raw.startsWith("/") ||
                    raw == ".." ||
                    raw.startsWith("../") ||
                    raw.contains("/../")
                ) {

                    problems.add(
                        "caminho inseguro no ZIP: $rawPath"
                    )
                }
            }

            // ----------------------------------------------------
            // MODDESC
            // ----------------------------------------------------

            val modDescEntry =
                entries.firstOrNull {

                    cleanByEntry
                        .getValue(it)
                        .substringAfterLast('/')
                        .equals(
                            "modDesc.xml",
                            true
                        )
                }

            if (
                modDescEntry == null
            ) {

                problems.add(
                    "modDesc.xml ausente"
                )

            } else {

                val modDesc =
                    readText(
                        zip,
                        modDescEntry
                    ).orEmpty()

                if (
                    modDesc.isBlank()
                ) {

                    problems.add(
                        "modDesc.xml vazio ou ilegível"
                    )

                } else {

                    val open =
                        Regex(
                            """<modDesc\b([^>]*)>""",
                            RegexOption.IGNORE_CASE
                        ).find(
                            modDesc
                        )

                    val attrs =
                        open
                            ?.groupValues
                            ?.getOrNull(1)
                            .orEmpty()

                    fun descriptorAttr(
                        name: String
                    ): String? {

                        return Regex(
                            """\b${Regex.escape(name)}\s*=\s*["']([^"']+)["']""",
                            RegexOption.IGNORE_CASE
                        ).find(
                            attrs
                        )
                            ?.groupValues
                            ?.getOrNull(1)
                            ?.trim()
                    }

                    val descVersion =
                        descriptorAttr(
                            "descVersion"
                        )

                    val titleId =
                        descriptorAttr(
                            "titleId"
                        )

                    // NÃO REPROVA FS25
                    if (
                        !descVersion.isNullOrBlank() &&
                        descVersion != "2"
                    ) {

                        infos.add(
                            "modDesc descVersion=$descVersion; " +
                                "base mobile usa descVersion=2 " +
                                "[informativo, não convertido]"
                        )
                    }

                    if (
                        descVersion.isNullOrBlank()
                    ) {

                        warnings.add(
                            "modDesc sem atributo descVersion"
                        )
                    }

                    if (
                        !titleId.isNullOrBlank() &&
                        !titleId.equals(
                            "fs26mobile",
                            true
                        )
                    ) {

                        infos.add(
                            "modDesc titleId=$titleId; diferente de fs26mobile"
                        )
                    }

                    val declared =
                        Regex(
                            """<storeItem\b[^>]*\bxmlFilename\s*=\s*["']([^"']+)["'][^>]*/?>""",
                            RegexOption.IGNORE_CASE
                        ).findAll(
                            modDesc
                        )
                            .map {

                                it.groupValues[1]
                                    .trim()
                            }
                            .filter {

                                it.isNotBlank()
                            }
                            .distinct()
                            .toList()

                    if (
                        declared.isEmpty()
                    ) {

                        warnings.add(
                            "modDesc sem storeItems declarados"
                        )
                    }

                    declared.forEach { item ->

                        if (
                            findInMod(
                                item,
                                "modDesc.xml",
                                available
                            ) == null
                        ) {

                            problems.add(
                                "storeItem declarado ausente: $item"
                            )
                        }
                    }
                }
            }

            // ----------------------------------------------------
            // RESOURCE TYPES
            // ----------------------------------------------------

            fun isOptionalVisual(
                reference: String
            ): Boolean {

                return reference.endsWith(
                    ".png",
                    true
                ) ||
                    reference.endsWith(
                        ".dds",
                        true
                    )
            }

            fun isOptionalAudio(
                reference: String
            ): Boolean {

                return reference.endsWith(
                    ".wav",
                    true
                ) ||
                    reference.endsWith(
                        ".ogg",
                        true
                    )
            }

            fun isEngineReference(
                reference: String
            ): Boolean {

                val value =
                    reference.trim()

                return value.startsWith(
                    "\$data/",
                    true
                ) ||
                    value.startsWith(
                        "\$dataS/",
                        true
                    ) ||
                    value.startsWith(
                        "\$shared/",
                        true
                    ) ||
                    value.startsWith(
                        "\$pdlcdir",
                        true
                    )
            }

            // ----------------------------------------------------
            // I3D DISCOVERY
            // ----------------------------------------------------

            fun collectI3dReferences(
                xml: String
            ): List<String> {

                val result =
                    LinkedHashSet<String>()

                Regex(
                    """<filename(?:\s[^>]*)?>\s*([^<]+?\.i3d)\s*</filename>""",
                    setOf(
                        RegexOption.IGNORE_CASE,
                        RegexOption.DOT_MATCHES_ALL
                    )
                ).findAll(
                    xml
                ).forEach {

                    val value =
                        it.groupValues
                            .getOrNull(1)
                            ?.trim()

                    if (
                        !value.isNullOrBlank()
                    ) {

                        result.add(
                            value
                        )
                    }
                }

                Regex(
                    """\b(?:filename|file|i3dFilename|template)\s*=\s*["']([^"']+\.i3d)["']""",
                    RegexOption.IGNORE_CASE
                ).findAll(
                    xml
                ).forEach {

                    val value =
                        it.groupValues
                            .getOrNull(1)
                            ?.trim()

                    if (
                        !value.isNullOrBlank()
                    ) {

                        result.add(
                            value
                        )
                    }
                }

                return result.toList()
            }

            var vehicles = 0

            // ----------------------------------------------------
            // XML SCAN
            // ----------------------------------------------------

            entries.forEach xmlLoop@{ entry ->

                val path =
                    cleanByEntry
                        .getValue(
                            entry
                        )

                if (
                    !path.endsWith(
                        ".xml",
                        true
                    ) ||
                    path.substringAfterLast('/')
                        .equals(
                            "modDesc.xml",
                            true
                        )
                ) {

                    return@xmlLoop
                }

                val content =
                    readText(
                        zip,
                        entry
                    )
                        ?: return@xmlLoop

                val hasVehicleRoot =
                    Regex(
                        """<vehicle(?:\s|>)""",
                        RegexOption.IGNORE_CASE
                    ).containsMatchIn(
                        content
                    )

                val hasStoreData =
                    Regex(
                        """<storeData(?:\s|>)""",
                        RegexOption.IGNORE_CASE
                    ).containsMatchIn(
                        content
                    )

                val isVehicleXml =
                    hasVehicleRoot &&
                        hasStoreData

                // ------------------------------------------------
                // GENERIC DEPENDENCY SCAN
                // ------------------------------------------------

                val dependencyRegex =
                    Regex(
                        """(?:filename|file|template|image|sound|sample)\s*=\s*["']([^"']+\.(?:wav|ogg|gls|png|dds|xml|i3d|i3d\.shapes))["']|<(?:filename|image)>\s*([^<]+\.(?:wav|ogg|gls|png|dds|xml|i3d|i3d\.shapes))\s*</(?:filename|image)>""",
                        RegexOption.IGNORE_CASE
                    )

                dependencyRegex
                    .findAll(
                        content
                    )
                    .forEach dependencyLoop@{ match ->

                        val reference =
                            match.groupValues
                                .drop(1)
                                .firstOrNull {

                                    it.isNotBlank()
                                }
                                ?.trim()
                                .orEmpty()

                        if (
                            reference.isBlank()
                        ) {

                            return@dependencyLoop
                        }

                        if (
                            isEngineReference(
                                reference
                            )
                        ) {

                            return@dependencyLoop
                        }

                        val found =
                            findInMod(
                                reference,
                                path,
                                available
                            )

                        if (
                            found != null
                        ) {

                            return@dependencyLoop
                        }

                        val shortName =
                            path.substringAfterLast('/')

                        when {

                            isOptionalVisual(
                                reference
                            ) -> {

                                warnings.add(
                                    "$shortName: imagem/recurso visual ausente ($reference)"
                                )
                            }

                            isOptionalAudio(
                                reference
                            ) -> {

                                warnings.add(
                                    "$shortName: áudio ausente ($reference)"
                                )
                            }

                            reference.endsWith(
                                ".i3d.shapes",
                                true
                            ) -> {

                                problems.add(
                                    "$shortName: shapes ausente ($reference)"
                                )
                            }

                            reference.endsWith(
                                ".i3d",
                                true
                            ) -> {

                                // Verificado especificamente abaixo.
                            }

                            reference.endsWith(
                                ".xml",
                                true
                            ) -> {

                                warnings.add(
                                    "$shortName: dependência XML local ausente ($reference)"
                                )
                            }

                            else -> {

                                warnings.add(
                                    "$shortName: dependência não localizada ($reference)"
                                )
                            }
                        }
                    }

                if (
                    !isVehicleXml
                ) {

                    return@xmlLoop
                }

                vehicles++

                // ------------------------------------------------
                // I3D
                // ------------------------------------------------

                val i3dReferences =
                    collectI3dReferences(
                        content
                    )

                if (
                    i3dReferences.isEmpty()
                ) {

                    warnings.add(
                        "${path.substringAfterLast('/')}: " +
                            "I3D principal não identificado no XML"
                    )

                } else {

                    i3dReferences.forEach i3dLoop@{ i3d ->

                        if (
                            isEngineReference(
                                i3d
                            )
                        ) {

                            infos.add(
                                "${path.substringAfterLast('/')}: " +
                                    "I3D externo/engine ($i3d)"
                            )

                            return@i3dLoop
                        }

                        val found =
                            findInMod(
                                i3d,
                                path,
                                available
                            )

                        if (
                            found == null
                        ) {

                            problems.add(
                                "${path.substringAfterLast('/')}: " +
                                    "I3D local declarado mas ausente ($i3d)"
                            )

                            return@i3dLoop
                        }

                        // ----------------------------------------
                        // I3D SHAPES
                        // ----------------------------------------

                        val i3dEntry =
                            cleanByEntry.entries
                                .firstOrNull {

                                    it.value.equals(
                                        found,
                                        true
                                    )
                                }
                                ?.key

                        val i3dText =
                            i3dEntry?.let {

                                readText(
                                    zip,
                                    it
                                )
                            }

                        if (
                            i3dText == null
                        ) {

                            return@i3dLoop
                        }

                        Regex(
                            """filename\s*=\s*["']([^"']+\.i3d\.shapes)["']""",
                            RegexOption.IGNORE_CASE
                        ).findAll(
                            i3dText
                        ).forEach shapeLoop@{ match ->

                            val shapeRef =
                                match.groupValues
                                    .getOrNull(1)
                                    ?.trim()
                                    .orEmpty()

                            if (
                                shapeRef.isBlank() ||
                                isEngineReference(
                                    shapeRef
                                )
                            ) {

                                return@shapeLoop
                            }

                            if (
                                findInMod(
                                    shapeRef,
                                    found,
                                    available
                                ) == null
                            ) {

                                problems.add(
                                    "${path.substringAfterLast('/')}: " +
                                        "shapes local declarado mas ausente ($shapeRef)"
                                )
                            }
                        }
                    }
                }
            }

            // ----------------------------------------------------
            // VEHICLE PRESENCE
            // ----------------------------------------------------

            if (
                vehicles == 0
            ) {

                problems.add(
                    "nenhum XML de veículo com storeData foi encontrado"
                )
            }

            // ----------------------------------------------------
            // ONLY FATAL BLOCKS
            // ----------------------------------------------------

            val ok =
                problems.isEmpty()

            val report =
                buildString {

                    append(
                        "${modZip.name}: " +
                            "$vehicles veículo(s), " +
                            "${entries.size} arquivo(s)"
                    )

                    if (
                        ok
                    ) {

                        append(
                            " — análise aprovada"
                        )

                        if (
                            warnings.isNotEmpty()
                        ) {

                            append(
                                " com ${warnings.size} aviso(s)"
                            )
                        }

                        if (
                            infos.isNotEmpty()
                        ) {

                            append(
                                " e ${infos.size} informação(ões)"
                            )
                        }

                    } else {

                        append(
                            " — ${problems.size} problema(s) fatal(is)"
                        )
                    }

                    problems.forEach {

                        append(
                            "\n  ✗ $it"
                        )
                    }

                    warnings.forEach {

                        append(
                            "\n  ! $it [não fatal]"
                        )
                    }

                    infos.forEach {

                        append(
                            "\n  ℹ $it"
                        )
                    }
                }

            Pair(
                ok,
                report
            )
        }
    }
}
