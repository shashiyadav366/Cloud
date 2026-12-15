package com.lagradost.cloudstream3.plugins

import android.os.Build
import android.util.Log
import java.io.BufferedInputStream
import java.io.BufferedOutputStream
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.security.MessageDigest
import java.util.zip.Adler32
import java.util.zip.ZipEntry
import java.util.zip.ZipFile
import java.util.zip.ZipInputStream
import java.util.zip.ZipOutputStream

/**
 * Compatibility shim for extensions that were built against a newer Android SDK.
 *
 * Extensions are ordinary dex files shipped inside the .cs3 archive. They are loaded with a
 * [dalvik.system.PathClassLoader] and are *not* rewritten by the app's own Java 8 desugaring.
 * A dex built with a recent Android SDK may therefore call methods that do not exist on older
 * devices. The most common cases are the [java.util.Map] default methods added in Android 7.0
 * (API 24), such as [java.util.HashMap.putIfAbsent] and
 * [java.util.HashMap.computeIfAbsent]:
 *
 * ```
 * No virtual method putIfAbsent(Ljava/lang/Object;Ljava/lang/Object;)Ljava/lang/Object;
 * in class Ljava/util/HashMap;
 * ```
 *
 * On API 21-23 we rewrite those method references inside a cached copy of the archive. The
 * original plugin file is never modified, so repository hash checks and update detection keep
 * working. `putIfAbsent` calls are rewritten to `put`; `computeIfAbsent` calls are only rewritten
 * when the mapping lambda simply forwards to a static one-argument method, because that rewrite
 * also avoids loading the API 24-only [java.util.function.Function] interface.
 *
 * `java.util.Base64` calls (API 26) are likewise rewritten to `android.util.Base64`, but only
 * when the dex already references the matching Android method id. That covers the factory +
 * encode/decode chains seen in practice; a dex without those ids is left alone.
 *
 * This is intentionally conservative and remains a best-effort fallback. Without it these
 * extensions cannot run on API 21-23 at all. Other Java 8 APIs that have no equivalent guarded
 * rewrite here (`Map.merge`, `Map.compute`, `Map.getOrDefault`) are left untouched.
 */
object PluginDexCompat {
    private const val TAG = "PluginDexCompat"

    /** Marker embedded in the generated cache file name. */
    private const val COMPAT_MARKER = ".android5-"

    /**
     * Cache format version. Bump this whenever the patching logic changes so a plugin that was
     * processed by an older shim is patched again.
     */
    private const val COMPAT_VERSION = 3

    private const val DEX_ENDIAN_CONSTANT = 0x12345678

    private val DEX_ENTRY_PATTERN = Regex("classes\\d*\\.dex")
    private val PLUGIN_EXTENSIONS = setOf("cs3", "zip")

    /**
     * Map classes whose `putIfAbsent`/`computeIfAbsent` are API 24 `java.util.Map` default methods.
     *
     * ConcurrentHashMap/ConcurrentMap are deliberately excluded: their `putIfAbsent` exists since
     * API 1 and is atomic, so rewriting it would change behaviour.
     */
    private val PATCHABLE_MAP_DESCRIPTORS = setOf(
        "Ljava/util/Map;",
        "Ljava/util/HashMap;",
        "Ljava/util/LinkedHashMap;",
        "Ljava/util/TreeMap;",
        "Ljava/util/WeakHashMap;",
        "Ljava/util/IdentityHashMap;",
        "Ljava/util/EnumMap;",
        "Ljava/util/SortedMap;",
        "Ljava/util/NavigableMap;",
        "Ljava/util/Properties;",
    )

    /**
     * Returns a file that [dalvik.system.PathClassLoader] can load on this device.
     *
     * On API 24+ or when no compatible patch is needed this returns [file] unchanged. On older
     * devices it returns a cached, patched copy next to [file]. Any failure returns [file], so
     * plugin loading never becomes worse than the unpatched behaviour.
     */
    @Synchronized
    fun prepare(file: File): File {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) return file
        if (!file.isFile) return file
        if (file.name.contains(COMPAT_MARKER)) return file
        if (file.extension.lowercase() !in PLUGIN_EXTENSIONS) return file

        val compatFile = compatFileFor(file)
        if (compatFile.isFile && compatFile.length() > 0L && isUsableArchive(compatFile)) {
            // Drop stale copies from older versions of this shim.
            deleteStaleCompatFiles(file, keep = compatFile)
            return compatFile
        }

        deleteStaleCompatFiles(file, keep = null)

        return try {
            val patched = buildPatchedArchive(file, compatFile)
            if (patched) {
                Log.i(TAG, "Created Android 5 dex compat copy: ${compatFile.absolutePath}")
                compatFile
            } else {
                file
            }
        } catch (t: Throwable) {
            Log.w(TAG, "Could not create dex compat copy for ${file.name}", t)
            compatFile.delete()
            file
        }
    }

    /**
     * Deletes generated compatibility copies for [file]. Called when the original plugin is
     * uninstalled so the cache cannot outlive its plugin.
     */
    @Synchronized
    fun deleteCompatFiles(file: File) {
        // Nothing is ever generated on API 24+, so keep the new-OS path completely untouched.
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) return
        deleteStaleCompatFiles(file, keep = null)
    }

    /**
     * Deletes compat copies in [dirs] that no longer belong to a plugin file present in
     * the same directory (uninstalled/replaced outside the per-plugin delete hooks).
     * Cheap directory scan; call only when no plugin load is in flight for these dirs.
     */
    @Synchronized
    fun deleteOrphanCompatFiles(dirs: Collection<File?>) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) return
        runCatching {
            for (dir in dirs.filterNotNull().distinct()) {
                if (!dir.isDirectory) continue
                val files = dir.listFiles().orEmpty()
                val keep = files
                    .filter { candidate ->
                        candidate.isFile &&
                            !candidate.name.contains(COMPAT_MARKER) &&
                            candidate.extension.lowercase() in PLUGIN_EXTENSIONS
                    }
                    .map { compatFileFor(it).name }
                    .toSet()
                files
                    .filter { candidate ->
                        candidate.isFile &&
                            candidate.name.contains(COMPAT_MARKER) &&
                            candidate.name !in keep
                    }
                    .forEach { orphan ->
                        if (orphan.delete()) {
                            Log.d(TAG, "Deleted orphan dex compat copy: ${orphan.name}")
                        }
                    }
            }
        }.onFailure { Log.w(TAG, "Could not clean orphan dex compat copies", it) }
    }

    private fun isUsableArchive(file: File): Boolean {
        return runCatching {
            ZipFile(file).use { zip ->
                zip.getEntry("manifest.json") != null
            }
        }.getOrDefault(false)
    }

    private fun compatFileFor(file: File): File {
        val extension = file.extension.ifBlank { "cs3" }
        val base = file.nameWithoutExtension
        val cacheKey = "${file.length()}-${file.lastModified()}"
        return File(file.parentFile, "$base$COMPAT_MARKER$COMPAT_VERSION-$cacheKey.$extension")
    }

    private fun deleteStaleCompatFiles(file: File, keep: File?) {
        val dir = file.parentFile ?: return
        val prefix = file.nameWithoutExtension + COMPAT_MARKER
        val extension = file.extension
        runCatching {
            dir.listFiles { candidate ->
                candidate.isFile &&
                        candidate.name.startsWith(prefix) &&
                        (extension.isEmpty() || candidate.name.endsWith(".$extension")) &&
                        candidate != keep
            }?.forEach { stale ->
                if (stale.delete()) {
                    Log.d(TAG, "Deleted stale dex compat copy: ${stale.name}")
                }
            }
        }
    }

    /**
     * @return true when [output] was written with at least one patched dex.
     */
    private fun buildPatchedArchive(input: File, output: File): Boolean {
        val inputLength = input.length()
        val inputLastModified = input.lastModified()

        // First pass: find the dex entries that actually need patching. This avoids rewriting
        // (and recompressing) every plugin archive on every startup when nothing has to change.
        val patchedDex = HashMap<String, ByteArray>()
        runCatching {
            ZipFile(input).use { zip ->
                val entries = zip.entries()
                while (entries.hasMoreElements()) {
                    val entry = entries.nextElement()
                    if (entry.isDirectory || !DEX_ENTRY_PATTERN.matches(entry.name)) continue

                    val original = zip.getInputStream(entry).use { it.readBytes() }
                    // Cheap short-circuit: most extensions use neither API 24 default method
                    // nor `java.util.Base64`.
                    if (!original.containsAnyAscii(
                            "putIfAbsent",
                            "computeIfAbsent",
                            "Ljava/util/Base64",
                        )
                    ) continue

                    val patched = runCatching { patchDex(original) }.getOrNull()
                    if (patched != null) patchedDex[entry.name] = patched
                }
            }
        }.getOrElse {
            Log.w(TAG, "Could not inspect dex entries in ${input.name}", it)
            return false
        }

        if (patchedDex.isEmpty()) return false

        // Do not combine dex bytes from one version of the file with resources from another.
        if (input.length() != inputLength || input.lastModified() != inputLastModified) {
            Log.w(TAG, "Plugin changed while creating dex compat copy: ${input.name}")
            return false
        }

        val temp = File(output.parentFile, output.name + ".tmp")
        temp.delete()

        var sawEntry = false
        try {
            ZipInputStream(BufferedInputStream(FileInputStream(input))).use { zipIn ->
                ZipOutputStream(BufferedOutputStream(FileOutputStream(temp))).use { zipOut ->
                    while (true) {
                        val entry = zipIn.nextEntry ?: break
                        sawEntry = true

                        val outEntry = ZipEntry(entry.name)
                        if (entry.time >= 0L) outEntry.time = entry.time
                        if (entry.comment != null) outEntry.comment = entry.comment

                        zipOut.putNextEntry(outEntry)

                        val patched = patchedDex[entry.name]
                        if (patched != null) {
                            zipIn.readBytes() // Consume the entry before writing the replacement.
                            zipOut.write(patched)
                        } else {
                            // Stream resources instead of buffering them, .cs3 archives can be large.
                            zipIn.copyTo(zipOut)
                        }

                        zipOut.closeEntry()
                        zipIn.closeEntry()
                    }
                }
            }
        } catch (t: Throwable) {
            temp.delete()
            throw t
        }

        if (!sawEntry) {
            temp.delete()
            return false
        }

        try {
            if (!temp.renameTo(output)) {
                temp.copyTo(output, overwrite = true)
                temp.delete()
            }
        } catch (t: Throwable) {
            temp.delete()
            throw t
        }
        return output.isFile && output.length() > 0L
    }

    /** Single-pass version of repeated [containsAscii] scans (one scan of the dex). */
    private fun ByteArray.containsAnyAscii(vararg values: String): Boolean {
        if (isEmpty()) return false
        for (start in indices) {
            val first = this[start]
            for (value in values) {
                if (value.isEmpty()) return true
                if (value[0].code.toByte() != first) continue
                if (start + value.length > size) continue
                var offset = 1
                while (offset < value.length &&
                    this[start + offset] == value[offset].code.toByte()
                ) {
                    offset++
                }
                if (offset == value.length) return true
            }
        }
        return false
    }

    /**
     * Rewrites API 24 [java.util.Map] default methods to API 1 equivalents where possible.
     *
     * @return the patched dex, or null when there is nothing to patch.
     */
    private fun patchDex(source: ByteArray): ByteArray? {
        if (source.size < 112) return null
        if (source[0] != 'd'.code.toByte() || source[1] != 'e'.code.toByte() ||
            source[2] != 'x'.code.toByte() || source[3] != '\n'.code.toByte()
        ) {
            return null
        }

        val dex = DexReader(source)
        if (dex.u4(40) != DEX_ENDIAN_CONSTANT) return null

        val fileSize = dex.u4(32)
        if (fileSize < 112 || fileSize > source.size) return null

        val stringIdsSize = dex.u4(56)
        val stringIdsOff = dex.u4(60)
        val typeIdsSize = dex.u4(64)
        val typeIdsOff = dex.u4(68)
        val protoIdsSize = dex.u4(72)
        val protoIdsOff = dex.u4(76)
        val methodIdsSize = dex.u4(88)
        val methodIdsOff = dex.u4(92)
        val classDefsSize = dex.u4(96)
        val classDefsOff = dex.u4(100)

        if (!dex.isSectionValid(stringIdsOff, stringIdsSize, 4, fileSize) ||
            !dex.isSectionValid(typeIdsOff, typeIdsSize, 4, fileSize) ||
            !dex.isSectionValid(protoIdsOff, protoIdsSize, 12, fileSize) ||
            !dex.isSectionValid(methodIdsOff, methodIdsSize, 8, fileSize) ||
            !dex.isSectionValid(classDefsOff, classDefsSize, 32, fileSize)
        ) {
            return null
        }

        var putIfAbsentStringIdx = -1
        var putStringIdx = -1
        var computeIfAbsentStringIdx = -1
        var applyStringIdx = -1
        var getEncoderStringIdx = -1
        var getUrlEncoderStringIdx = -1
        var getDecoderStringIdx = -1
        var withoutPaddingStringIdx = -1
        var encodeToStringStringIdx = -1
        var decodeStringIdx = -1
        for (i in 0 until stringIdsSize) {
            when (dex.stringAt(stringIdsOff, i)) {
                "putIfAbsent" -> putIfAbsentStringIdx = i
                "put" -> putStringIdx = i
                "computeIfAbsent" -> computeIfAbsentStringIdx = i
                "apply" -> applyStringIdx = i
                "getEncoder" -> getEncoderStringIdx = i
                "getUrlEncoder" -> getUrlEncoderStringIdx = i
                "getDecoder" -> getDecoderStringIdx = i
                "withoutPadding" -> withoutPaddingStringIdx = i
                "encodeToString" -> encodeToStringStringIdx = i
                "decode" -> decodeStringIdx = i
            }
        }
        val hasMapPatch =
            (putIfAbsentStringIdx >= 0 || computeIfAbsentStringIdx >= 0) && putStringIdx >= 0
        val hasBase64Name =
            getEncoderStringIdx >= 0 || getUrlEncoderStringIdx >= 0 || getDecoderStringIdx >= 0
        if (!hasMapPatch && !hasBase64Name) return null

        val typeDescriptors = Array(typeIdsSize) { index ->
            dex.stringAt(stringIdsOff, dex.u4(typeIdsOff + index * 4))
        }
        val mapTypeIndices = HashSet<Int>()
        var mapInterfaceTypeIdx = -1
        var objectTypeIdx = -1
        for (index in typeDescriptors.indices) {
            val descriptor = typeDescriptors[index]
            if (descriptor in PATCHABLE_MAP_DESCRIPTORS) {
                mapTypeIndices.add(index)
            }
            when (descriptor) {
                "Ljava/util/Map;" -> mapInterfaceTypeIdx = index
                "Ljava/lang/Object;" -> objectTypeIdx = index
            }
        }

        val base64Ids = if (hasBase64Name) {
            findBase64MethodIds(
                dex = dex,
                methodIdsSize = methodIdsSize,
                methodIdsOff = methodIdsOff,
                protoIdsOff = protoIdsOff,
                typeDescriptors = typeDescriptors,
                getEncoderStringIdx = getEncoderStringIdx,
                getUrlEncoderStringIdx = getUrlEncoderStringIdx,
                getDecoderStringIdx = getDecoderStringIdx,
                withoutPaddingStringIdx = withoutPaddingStringIdx,
                encodeToStringStringIdx = encodeToStringStringIdx,
                decodeStringIdx = decodeStringIdx,
            )
        } else {
            null
        }
        val hasBase64Patch = base64Ids != null &&
                (base64Ids.androidEncode >= 0 || base64Ids.androidDecode >= 0)
        if (mapTypeIndices.isEmpty() && !hasBase64Patch) return null

        val keys = LongArray(methodIdsSize)
        val existingKeys = HashSet<Long>(methodIdsSize)
        val keyToIndex = HashMap<Long, Int>(methodIdsSize)
        for (i in 0 until methodIdsSize) {
            val key = dex.methodKey(methodIdsOff, i)
            keys[i] = key
            existingKeys.add(key)
            if (!keyToIndex.containsKey(key)) keyToIndex[key] = i
        }

        val patchedIndices = ArrayList<Int>()
        val methodReferenceTargets = HashMap<Int, MethodPatchTarget>()
        if (putIfAbsentStringIdx >= 0 && putStringIdx >= 0) {
            val mapPutMethodIdx = findMapPutMethodIndex(
                dex = dex,
                methodIdsSize = methodIdsSize,
                methodIdsOff = methodIdsOff,
                protoIdsOff = protoIdsOff,
                mapInterfaceTypeIdx = mapInterfaceTypeIdx,
                objectTypeIdx = objectTypeIdx,
                putStringIdx = putStringIdx,
            )

            for (i in 0 until methodIdsSize) {
                val offset = methodIdsOff + i * 8
                val classIdx = dex.u2(offset)
                val nameIdx = dex.u4(offset + 4)

                if (classIdx !in mapTypeIndices || nameIdx != putIfAbsentStringIdx) continue

                val protoIdx = dex.u2(offset + 2)
                val newKey = buildMethodKey(classIdx, putStringIdx, protoIdx)

                // DEX method ids must stay unique and strictly sorted by (class, name, proto).
                // When renaming is impossible, rewrite the call sites to an existing `put` id.
                val canRename = !existingKeys.contains(newKey) &&
                        (i == 0 || newKey > keys[i - 1]) &&
                        (i + 1 >= methodIdsSize || newKey < keys[i + 1])
                if (canRename) {
                    keys[i] = newKey
                    existingKeys.add(newKey)
                    keyToIndex[newKey] = i
                    patchedIndices.add(i)
                    continue
                }

                val sameClassPut = keyToIndex[newKey]
                if (sameClassPut != null) {
                    val isInterface = dex.u2(methodIdsOff + sameClassPut * 8) == mapInterfaceTypeIdx
                    methodReferenceTargets[i] = MethodPatchTarget(sameClassPut, isInterface)
                } else if (mapPutMethodIdx >= 0) {
                    methodReferenceTargets[i] = MethodPatchTarget(mapPutMethodIdx, true)
                }
            }
        }

        val hasComputePatch = computeIfAbsentStringIdx >= 0 && applyStringIdx >= 0 && putStringIdx >= 0
        val codeOffsets = if (hasComputePatch || methodReferenceTargets.isNotEmpty() || hasBase64Patch) {
            findCodeOffsets(dex, classDefsOff, classDefsSize, methodIdsSize)
        } else {
            null
        }

        val codePatches = ArrayList<CodePatch>()
        if (hasComputePatch) {
            codePatches.addAll(
                patchComputeIfAbsentCalls(
                    source = source,
                    dex = dex,
                    methodIdsSize = methodIdsSize,
                    methodIdsOff = methodIdsOff,
                    protoIdsOff = protoIdsOff,
                    typeDescriptors = typeDescriptors,
                    mapTypeIndices = mapTypeIndices,
                    mapInterfaceTypeIdx = mapInterfaceTypeIdx,
                    objectTypeIdx = objectTypeIdx,
                    computeIfAbsentStringIdx = computeIfAbsentStringIdx,
                    putStringIdx = putStringIdx,
                    applyStringIdx = applyStringIdx,
                    codeOffsets = codeOffsets!!,
                )
            )
        }
        if (methodReferenceTargets.isNotEmpty()) {
            codePatches.addAll(
                patchMethodReferences(
                    source = source,
                    dex = dex,
                    methodIdsSize = methodIdsSize,
                    codeOffsets = codeOffsets!!,
                    targets = methodReferenceTargets,
                )
            )
        }
        if (hasBase64Patch) {
            codePatches.addAll(
                patchBase64Calls(
                    source = source,
                    dex = dex,
                    methodIdsSize = methodIdsSize,
                    codeOffsets = codeOffsets!!,
                    ids = base64Ids!!,
                )
            )
        }

        if (patchedIndices.isEmpty() && codePatches.isEmpty()) return null

        val patched = source.copyOf()
        for (index in patchedIndices) {
            writeU4(patched, methodIdsOff + index * 8 + 4, putStringIdx)
        }
        for (patch in codePatches) {
            for (wordIndex in patch.words.indices) {
                writeU2(patched, patch.offset + wordIndex * 2, patch.words[wordIndex])
            }
        }

        // Recompute the DEX signature (SHA-1 over everything after the signature field) and
        // then the header checksum (Adler-32 over everything after the checksum field).
        val signature = MessageDigest.getInstance("SHA-1")
            .digest(patched.copyOfRange(32, fileSize))
        System.arraycopy(signature, 0, patched, 12, 20)

        val adler = Adler32()
        adler.update(patched, 12, fileSize - 12)
        writeU4(patched, 8, adler.value.toInt())

        return patched
    }

    /**
     * Finds `computeIfAbsent` call sites whose lambda forwards to a simple static factory and
     * rewrites them to an inline static call followed by `Map.put`.
     *
     * The factory is invoked unconditionally and the result is stored with `put`. That is
     * equivalent for the static-initialization lookups these plugins use, and it avoids loading
     * the API 24-only `java.util.function.Function` lambda class.
     */
    private fun patchComputeIfAbsentCalls(
        source: ByteArray,
        dex: DexReader,
        methodIdsSize: Int,
        methodIdsOff: Int,
        protoIdsOff: Int,
        typeDescriptors: Array<String>,
        mapTypeIndices: Set<Int>,
        mapInterfaceTypeIdx: Int,
        objectTypeIdx: Int,
        computeIfAbsentStringIdx: Int,
        putStringIdx: Int,
        applyStringIdx: Int,
        codeOffsets: IntArray,
    ): List<CodePatch> {
        val mapPutMethodIdx = findMapPutMethodIndex(
            dex = dex,
            methodIdsSize = methodIdsSize,
            methodIdsOff = methodIdsOff,
            protoIdsOff = protoIdsOff,
            mapInterfaceTypeIdx = mapInterfaceTypeIdx,
            objectTypeIdx = objectTypeIdx,
            putStringIdx = putStringIdx,
        )
        if (mapPutMethodIdx < 0) return emptyList()

        val computeMethodIndices = HashSet<Int>()
        for (i in 0 until methodIdsSize) {
            val offset = methodIdsOff + i * 8
            if (dex.u2(offset) in mapTypeIndices &&
                dex.u4(offset + 4) == computeIfAbsentStringIdx
            ) {
                computeMethodIndices.add(i)
            }
        }
        if (computeMethodIndices.isEmpty()) return emptyList()

        val patches = ArrayList<CodePatch>()
        val visitedCode = HashSet<Int>()
        for (methodIdx in 0 until methodIdsSize) {
            val codeOff = codeOffsets[methodIdx]
            if (codeOff <= 0 || !visitedCode.add(codeOff)) continue
            val callerClassIdx = dex.u2(methodIdsOff + methodIdx * 8)

            val registersSize = dex.u2(codeOff)
            val insnsSize = dex.u4(codeOff + 12)
            if (insnsSize <= 0) continue
            val start = codeOff + 16
            val endLong = start.toLong() + insnsSize.toLong() * 2L
            if (start < 0 || endLong > source.size.toLong()) continue
            val end = endLong.toInt()

            var previous2Start = -1
            var previous2Opcode = -1
            var previous1Start = -1
            var previous1Opcode = -1
            var offset = start
            while (offset < end) {
                val opcode = source[offset].toInt() and 0xFF
                if (opcode in 0x6e..0x72) {
                    val methodRef = dex.u2(offset + 2)
                    if (methodRef in computeMethodIndices) {
                        val patch = buildComputePatch(
                            source = source,
                            dex = dex,
                            callOffset = offset,
                            previous1Start = previous1Start,
                            previous1Opcode = previous1Opcode,
                            previous2Start = previous2Start,
                            previous2Opcode = previous2Opcode,
                            codeEnd = end,
                            registersSize = registersSize,
                            typeDescriptors = typeDescriptors,
                            protoIdsOff = protoIdsOff,
                            methodIdsOff = methodIdsOff,
                            methodIdsSize = methodIdsSize,
                            codeOffsets = codeOffsets,
                            callerClassIdx = callerClassIdx,
                            applyStringIdx = applyStringIdx,
                            mapPutMethodIdx = mapPutMethodIdx,
                        )
                        if (patch != null) patches.add(patch)
                    }
                }

                val next = instructionEnd(dex, offset, end)
                if (next <= offset) break
                previous2Start = previous1Start
                previous2Opcode = previous1Opcode
                previous1Start = offset
                previous1Opcode = opcode
                offset = next
            }
        }
        return patches
    }

    private fun findCodeOffsets(
        dex: DexReader,
        classDefsOff: Int,
        classDefsSize: Int,
        methodIdsSize: Int,
    ): IntArray {
        val codeOffsets = IntArray(methodIdsSize) { -1 }
        for (i in 0 until classDefsSize) {
            try {
                val classDataOff = dex.u4(classDefsOff + i * 32 + 24)
                if (classDataOff == 0) continue

                var offset = classDataOff
                var result = dex.readUleb128(offset)

                val staticFields = result.first
                offset = result.second
                result = dex.readUleb128(offset)
                val instanceFields = result.first
                offset = result.second
                result = dex.readUleb128(offset)
                val directMethods = result.first
                offset = result.second
                result = dex.readUleb128(offset)
                val virtualMethods = result.first
                offset = result.second

                if (staticFields < 0 || instanceFields < 0 ||
                    directMethods < 0 || virtualMethods < 0
                ) {
                    continue
                }
                if (directMethods > methodIdsSize || virtualMethods > methodIdsSize) continue

                val fieldCount = staticFields + instanceFields
                if (fieldCount < 0 || fieldCount > 0xFFFF) continue
                repeat(fieldCount) {
                    offset = dex.readUleb128(offset).second
                    offset = dex.readUleb128(offset).second
                }

                var methodIdx = 0
                repeat(directMethods) {
                    val diff = dex.readUleb128(offset)
                    if (diff.first < 0 || methodIdx > Int.MAX_VALUE - diff.first) {
                        throw IllegalArgumentException("Invalid DEX method index")
                    }
                    methodIdx += diff.first
                    offset = diff.second
                    offset = dex.readUleb128(offset).second
                    val codeOff = dex.readUleb128(offset)
                    offset = codeOff.second
                    if (methodIdx in 0 until methodIdsSize && codeOff.first > 0) {
                        codeOffsets[methodIdx] = codeOff.first
                    }
                }

                methodIdx = 0
                repeat(virtualMethods) {
                    val diff = dex.readUleb128(offset)
                    if (diff.first < 0 || methodIdx > Int.MAX_VALUE - diff.first) {
                        throw IllegalArgumentException("Invalid DEX method index")
                    }
                    methodIdx += diff.first
                    offset = diff.second
                    offset = dex.readUleb128(offset).second
                    val codeOff = dex.readUleb128(offset)
                    offset = codeOff.second
                    if (methodIdx in 0 until methodIdsSize && codeOff.first > 0) {
                        codeOffsets[methodIdx] = codeOff.first
                    }
                }
            } catch (t: Throwable) {
                // Ignore malformed class data and keep scanning the rest of the dex.
            }
        }
        return codeOffsets
    }

    /**
     * Finds `(Object, Object) -> Object` `put` on `java.util.Map`.
     *
     * Every map type has a compatible `put`, but the dex only contains the ids it references.
     * The interface id is the preferred fallback because it is shared by all map classes.
     */
    private fun findMapPutMethodIndex(
        dex: DexReader,
        methodIdsSize: Int,
        methodIdsOff: Int,
        protoIdsOff: Int,
        mapInterfaceTypeIdx: Int,
        objectTypeIdx: Int,
        putStringIdx: Int,
    ): Int {
        if (mapInterfaceTypeIdx < 0 || objectTypeIdx < 0) return -1
        for (i in 0 until methodIdsSize) {
            val offset = methodIdsOff + i * 8
            if (dex.u2(offset) != mapInterfaceTypeIdx) continue
            if (dex.u4(offset + 4) != putStringIdx) continue

            val proto = dex.protoAt(protoIdsOff, dex.u2(offset + 2))
            if (proto.returnTypeIdx == objectTypeIdx &&
                proto.parameterTypeIdxs.size == 2 &&
                proto.parameterTypeIdxs[0] == objectTypeIdx &&
                proto.parameterTypeIdxs[1] == objectTypeIdx
            ) {
                return i
            }
        }
        return -1
    }

    /**
     * Rewrites call sites that reference one method id to another method id.
     *
     * Used for `putIfAbsent` when its id cannot simply be renamed to `put` because the dex
     * already contains that exact method id. Calls to `java.util.Map.put` are also switched from
     * `invoke-virtual` to `invoke-interface`.
     */
    private fun patchMethodReferences(
        source: ByteArray,
        dex: DexReader,
        methodIdsSize: Int,
        codeOffsets: IntArray,
        targets: Map<Int, MethodPatchTarget>,
    ): List<CodePatch> {
        val patches = ArrayList<CodePatch>()
        val visitedCode = HashSet<Int>()
        for (methodIdx in 0 until methodIdsSize) {
            val codeOff = codeOffsets[methodIdx]
            if (codeOff <= 0 || !visitedCode.add(codeOff)) continue

            val insnsSize = dex.u4(codeOff + 12)
            if (insnsSize <= 0) continue
            val start = codeOff + 16
            val endLong = start.toLong() + insnsSize.toLong() * 2L
            if (start < 0 || endLong > source.size.toLong()) continue
            val end = endLong.toInt()

            var offset = start
            while (offset < end) {
                val opcode = source[offset].toInt() and 0xFF
                if (opcode in 0x6e..0x72 || opcode in 0x74..0x78) {
                    val sourceMethodIdx = dex.u2(offset + 2)
                    val target = targets[sourceMethodIdx]
                    if (target != null) {
                        val newOpcode = when {
                            !target.forceInterface -> opcode
                            opcode == 0x6e -> 0x72
                            opcode == 0x74 -> 0x78
                            opcode == 0x72 || opcode == 0x78 -> opcode
                            else -> -1
                        }
                        if (newOpcode >= 0) {
                            val word0 = dex.u2(offset)
                            patches.add(
                                CodePatch(
                                    offset = offset,
                                    words = intArrayOf(
                                        (word0 and 0xFF00) or newOpcode,
                                        target.methodIdx,
                                    ),
                                )
                            )
                        }
                    }
                }

                val next = instructionEnd(dex, offset, end)
                if (next <= offset) break
                offset = next
            }
        }
        return patches
    }

    private class Base64MethodIds(
        val getEncoder: Int,
        val getUrlEncoder: Int,
        val getDecoder: Int,
        val withoutPadding: Int,
        val javaEncode: Int,
        val javaDecode: Int,
        val androidEncode: Int,
        val androidDecode: Int,
    )

    private fun typeIndexOf(typeDescriptors: Array<String>, descriptor: String): Int {
        for (i in typeDescriptors.indices) {
            if (typeDescriptors[i] == descriptor) return i
        }
        return -1
    }

    private fun protoMatches(
        dex: DexReader,
        protoIdsOff: Int,
        protoIdx: Int,
        returnTypeIdx: Int,
        parameterTypeIdxs: IntArray,
    ): Boolean {
        if (returnTypeIdx < 0) return false
        for (param in parameterTypeIdxs) if (param < 0) return false
        val proto = dex.protoAt(protoIdsOff, protoIdx)
        return proto.returnTypeIdx == returnTypeIdx &&
                proto.parameterTypeIdxs.contentEquals(parameterTypeIdxs)
    }

    /**
     * Finds the `java.util.Base64` factory/consumer method ids and the matching
     * `android.util.Base64` ids already present in this dex, if any.
     */
    private fun findBase64MethodIds(
        dex: DexReader,
        methodIdsSize: Int,
        methodIdsOff: Int,
        protoIdsOff: Int,
        typeDescriptors: Array<String>,
        getEncoderStringIdx: Int,
        getUrlEncoderStringIdx: Int,
        getDecoderStringIdx: Int,
        withoutPaddingStringIdx: Int,
        encodeToStringStringIdx: Int,
        decodeStringIdx: Int,
    ): Base64MethodIds {
        val none = Base64MethodIds(-1, -1, -1, -1, -1, -1, -1, -1)
        val javaTypeIdx = typeIndexOf(typeDescriptors, "Ljava/util/Base64;")
        val androidTypeIdx = typeIndexOf(typeDescriptors, "Landroid/util/Base64;")
        val encoderTypeIdx = typeIndexOf(typeDescriptors, "Ljava/util/Base64\$Encoder;")
        val decoderTypeIdx = typeIndexOf(typeDescriptors, "Ljava/util/Base64\$Decoder;")
        val stringTypeIdx = typeIndexOf(typeDescriptors, "Ljava/lang/String;")
        val bytesTypeIdx = typeIndexOf(typeDescriptors, "[B")
        val intTypeIdx = typeIndexOf(typeDescriptors, "I")
        if (javaTypeIdx < 0 || androidTypeIdx < 0) return none

        var getEncoder = -1
        var getUrlEncoder = -1
        var getDecoder = -1
        var withoutPadding = -1
        var javaEncode = -1
        var javaDecode = -1
        var androidEncode = -1
        var androidDecode = -1
        val empty = IntArray(0)
        for (i in 0 until methodIdsSize) {
            val offset = methodIdsOff + i * 8
            val classIdx = dex.u2(offset)
            val protoIdx = dex.u2(offset + 2)
            val nameIdx = dex.u4(offset + 4)
            if (classIdx == javaTypeIdx && nameIdx == getEncoderStringIdx && getEncoder < 0 &&
                protoMatches(dex, protoIdsOff, protoIdx, encoderTypeIdx, empty)
            ) {
                getEncoder = i
            } else if (classIdx == javaTypeIdx && nameIdx == getUrlEncoderStringIdx &&
                getUrlEncoder < 0 &&
                protoMatches(dex, protoIdsOff, protoIdx, encoderTypeIdx, empty)
            ) {
                getUrlEncoder = i
            } else if (classIdx == javaTypeIdx && nameIdx == getDecoderStringIdx &&
                getDecoder < 0 &&
                protoMatches(dex, protoIdsOff, protoIdx, decoderTypeIdx, empty)
            ) {
                getDecoder = i
            } else if (classIdx == encoderTypeIdx && nameIdx == withoutPaddingStringIdx &&
                withoutPadding < 0 &&
                protoMatches(dex, protoIdsOff, protoIdx, encoderTypeIdx, empty)
            ) {
                withoutPadding = i
            } else if (classIdx == encoderTypeIdx && nameIdx == encodeToStringStringIdx &&
                javaEncode < 0 &&
                protoMatches(dex, protoIdsOff, protoIdx, stringTypeIdx, intArrayOf(bytesTypeIdx))
            ) {
                javaEncode = i
            } else if (classIdx == decoderTypeIdx && nameIdx == decodeStringIdx &&
                javaDecode < 0 &&
                protoMatches(dex, protoIdsOff, protoIdx, bytesTypeIdx, intArrayOf(stringTypeIdx))
            ) {
                javaDecode = i
            } else if (classIdx == androidTypeIdx && nameIdx == encodeToStringStringIdx &&
                androidEncode < 0 &&
                protoMatches(
                    dex, protoIdsOff, protoIdx, stringTypeIdx,
                    intArrayOf(bytesTypeIdx, intTypeIdx),
                )
            ) {
                androidEncode = i
            } else if (classIdx == androidTypeIdx && nameIdx == decodeStringIdx &&
                androidDecode < 0 &&
                protoMatches(
                    dex, protoIdsOff, protoIdx, bytesTypeIdx,
                    intArrayOf(stringTypeIdx, intTypeIdx),
                )
            ) {
                androidDecode = i
            }
        }
        return Base64MethodIds(
            getEncoder, getUrlEncoder, getDecoder, withoutPadding,
            javaEncode, javaDecode, androidEncode, androidDecode,
        )
    }

    /**
     * Rewrites `Base64.getEncoder().encodeToString(bytes)` /
     * `Base64.getDecoder().decode(text)` chains to the statically equivalent
     * `android.util.Base64` calls already referenced by the dex.
     *
     * The factory result register is reused as the flag register: the factory invoke becomes
     * `const vR, flag`, its `move-result-object` is nopped, an optional `withoutPadding()` call
     * is nopped, and the consumer becomes `invoke-static {arg, vR}, android.util.Base64.*`.
     * Flags: standard encoder `NO_WRAP` (2), URL encoder `URL_SAFE|NO_WRAP` (10) plus
     * `NO_PADDING` (1) when `withoutPadding()` was present, decoder `DEFAULT` (0).
     */
    private fun patchBase64Calls(
        source: ByteArray,
        dex: DexReader,
        methodIdsSize: Int,
        codeOffsets: IntArray,
        ids: Base64MethodIds,
    ): List<CodePatch> {
        if (ids.androidEncode < 0 && ids.androidDecode < 0) return emptyList()
        val patches = ArrayList<CodePatch>()
        val visitedCode = HashSet<Int>()
        for (methodIdx in 0 until methodIdsSize) {
            val codeOff = codeOffsets[methodIdx]
            if (codeOff <= 0 || !visitedCode.add(codeOff)) continue

            val registersSize = dex.u2(codeOff)
            val insnsSize = dex.u4(codeOff + 12)
            if (insnsSize <= 0) continue
            val start = codeOff + 16
            val endLong = start.toLong() + insnsSize.toLong() * 2L
            if (start < 0 || endLong > source.size.toLong()) continue
            val end = endLong.toInt()

            val offsets = ArrayList<Int>()
            val opcodes = ArrayList<Int>()
            var scan = start
            var malformed = false
            while (scan < end) {
                val next = instructionEnd(dex, scan, end)
                if (next <= scan) {
                    malformed = true
                    break
                }
                offsets.add(scan)
                opcodes.add(source[scan].toInt() and 0xFF)
                scan = next
            }
            if (malformed) continue

            var index = 0
            while (index < offsets.size) {
                val offset = offsets[index]
                if (opcodes[index] != 0x71) {
                    index++
                    continue
                }
                val factoryMethodIdx = dex.u2(offset + 2)
                var isEncode = false
                var baseFlag = 0
                when (factoryMethodIdx) {
                    ids.getEncoder -> {
                        isEncode = true
                        baseFlag = 2
                    }
                    ids.getUrlEncoder -> {
                        isEncode = true
                        baseFlag = 10
                    }
                    ids.getDecoder -> {
                        isEncode = false
                        baseFlag = 0
                    }
                    else -> {
                        index++
                        continue
                    }
                }
                val androidMethodIdx = if (isEncode) ids.androidEncode else ids.androidDecode
                if (androidMethodIdx < 0) {
                    index++
                    continue
                }
                if (((dex.u2(offset) ushr 12) and 0xF) != 0) {
                    index++
                    continue
                }
                if (index + 1 >= offsets.size || opcodes[index + 1] != 0x0c) {
                    index++
                    continue
                }
                val resultOffset = offsets[index + 1]
                if (resultOffset != offset + 6) {
                    index++
                    continue
                }
                val regR = (dex.u2(resultOffset) ushr 8) and 0xFF
                if (regR > 0xF || regR >= registersSize) {
                    index++
                    continue
                }

                var padded = false
                val localPatches = ArrayList<CodePatch>()
                var consumerOffset = -1
                var consumerArgReg = -1
                var j = index + 2
                var aborted = false
                while (j < offsets.size && consumerOffset < 0 && !aborted) {
                    val oo = offsets[j]
                    val oop = opcodes[j]
                    if (oop in 0x6e..0x72 || oop in 0x74..0x78) {
                        val omid = dex.u2(oo + 2)
                        if (omid == ids.getEncoder || omid == ids.getUrlEncoder ||
                            omid == ids.getDecoder
                        ) {
                            aborted = true
                            break
                        }
                        if (isEncode && omid == ids.withoutPadding && !padded) {
                            val w = dex.u2(oo)
                            if (oop != 0x6e || ((w ushr 12) and 0xF) != 1 ||
                                (dex.u2(oo + 4) and 0xF) != regR ||
                                j + 1 >= offsets.size || opcodes[j + 1] != 0x0c ||
                                ((dex.u2(offsets[j + 1]) ushr 8) and 0xFF) != regR
                            ) {
                                aborted = true
                                break
                            }
                            padded = true
                            localPatches.add(CodePatch(oo, intArrayOf(0, 0, 0)))
                            localPatches.add(CodePatch(offsets[j + 1], intArrayOf(0)))
                            j += 2
                            continue
                        }
                        if (isEncode && omid == ids.javaEncode) {
                            val w = dex.u2(oo)
                            val regs = dex.u2(oo + 4)
                            val argReg = (regs ushr 4) and 0xF
                            if (oop != 0x6e || ((w ushr 12) and 0xF) != 2 ||
                                (regs and 0xF) != regR || argReg == regR
                            ) {
                                aborted = true
                                break
                            }
                            consumerOffset = oo
                            consumerArgReg = argReg
                            break
                        }
                        if (!isEncode && omid == ids.javaDecode) {
                            val w = dex.u2(oo)
                            val regs = dex.u2(oo + 4)
                            val argReg = (regs ushr 4) and 0xF
                            if (oop != 0x6e || ((w ushr 12) and 0xF) != 2 ||
                                (regs and 0xF) != regR || argReg == regR
                            ) {
                                aborted = true
                                break
                            }
                            consumerOffset = oo
                            consumerArgReg = argReg
                            break
                        }
                        if (invokeUsesRegister(dex, oo, oop, regR)) aborted = true
                        j++
                    } else {
                        if (oop == 0x00) {
                            if (dex.u2(oo) != 0) aborted = true else j++
                            continue
                        }
                        if (oop in 0x0e..0x11 || oop == 0x26 || oop == 0x27 ||
                            oop in 0x28..0x2c || oop in 0x32..0x3d
                        ) {
                            aborted = true
                            break
                        }
                        if ((oop == 0x1d || oop == 0x1e) &&
                            ((dex.u2(oo) ushr 8) and 0xFF) == regR
                        ) {
                            aborted = true
                            break
                        }
                        val written = writtenRegister(dex, oo, oop)
                        if (written == -2 || written == regR) {
                            aborted = true
                            break
                        }
                        if (moveSourceRegister(dex, oo, oop) == regR) {
                            aborted = true
                            break
                        }
                        j++
                    }
                }
                if (aborted || consumerOffset < 0) {
                    index++
                    continue
                }
                // The consumer result must land back in vR, proving the factory object is dead.
                if (j + 1 >= offsets.size || opcodes[j + 1] != 0x0c ||
                    offsets[j + 1] != consumerOffset + 6 ||
                    ((dex.u2(offsets[j + 1]) ushr 8) and 0xFF) != regR
                ) {
                    index++
                    continue
                }

                val flag = baseFlag or (if (padded) 1 else 0)
                patches.add(
                    CodePatch(
                        offset,
                        intArrayOf(0x0014 or (regR shl 8), flag and 0xFFFF, (flag ushr 16) and 0xFFFF),
                    )
                )
                patches.add(CodePatch(resultOffset, intArrayOf(0)))
                patches.addAll(localPatches)
                patches.add(
                    CodePatch(
                        consumerOffset,
                        intArrayOf(
                            0x0071 or (2 shl 12),
                            androidMethodIdx,
                            consumerArgReg or (regR shl 4),
                        ),
                    )
                )
                index = j + 1
            }
        }
        return patches
    }

    private fun invokeUsesRegister(dex: DexReader, offset: Int, opcode: Int, reg: Int): Boolean {
        val w = dex.u2(offset)
        if (opcode in 0x6e..0x72) {
            val argCount = (w ushr 12) and 0xF
            val regs = dex.u2(offset + 4)
            val count = if (argCount == 5) 5 else argCount
            for (i in 0 until count) {
                val used = if (i < 4) {
                    (regs ushr (i * 4)) and 0xF
                } else {
                    (w ushr 8) and 0xF
                }
                if (used == reg) return true
            }
            return false
        }
        if (opcode in 0x74..0x78) {
            val count = (w ushr 8) and 0xFF
            val first = dex.u2(offset + 4)
            return reg >= first && reg < first + count
        }
        return true
    }

    /** Destination register, `-1` when the instruction writes none, `-2` when unknown. */
    private fun writtenRegister(dex: DexReader, offset: Int, opcode: Int): Int {
        val w = dex.u2(offset)
        return when (opcode) {
            0x01, 0x04, 0x07 -> (w ushr 8) and 0xF
            0x02, 0x05, 0x08 -> (w ushr 8) and 0xFF
            0x03, 0x06, 0x09 -> dex.u2(offset + 2)
            0x0a, 0x0b, 0x0c, 0x0d -> (w ushr 8) and 0xFF
            0x12 -> (w ushr 8) and 0xF
            0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b -> (w ushr 8) and 0xFF
            0x1c, 0x1f, 0x20, 0x21, 0x22, 0x23 -> (w ushr 8) and 0xF
            in 0x2d..0x31 -> (w ushr 8) and 0xF
            in 0x44..0x4a -> (w ushr 8) and 0xF
            in 0x52..0x58 -> (w ushr 8) and 0xF
            in 0x60..0x66 -> (w ushr 8) and 0xFF
            in 0x7b..0x8f -> (w ushr 8) and 0xF
            in 0x90..0xcf -> (w ushr 8) and 0xF
            in 0xd0..0xe2 -> (w ushr 8) and 0xF
            0xfe, 0xff -> (w ushr 8) and 0xFF
            0x00, 0x0e, 0x0f, 0x10, 0x11, 0x1d, 0x1e, 0x27,
            in 0x4b..0x51, in 0x59..0x5f, in 0x67..0x6d -> -1

            else -> -2
        }
    }

    private fun moveSourceRegister(dex: DexReader, offset: Int, opcode: Int): Int {
        val w = dex.u2(offset)
        return when (opcode) {
            0x01, 0x04, 0x07 -> (w ushr 12) and 0xF
            0x02, 0x05, 0x08 -> dex.u2(offset + 2)
            0x03, 0x06, 0x09 -> dex.u2(offset + 4)
            0x1f -> (w ushr 8) and 0xF
            else -> -1
        }
    }

    private fun buildComputePatch(
        source: ByteArray,
        dex: DexReader,
        callOffset: Int,
        previous1Start: Int,
        previous1Opcode: Int,
        previous2Start: Int,
        previous2Opcode: Int,
        codeEnd: Int,
        registersSize: Int,
        typeDescriptors: Array<String>,
        protoIdsOff: Int,
        methodIdsOff: Int,
        methodIdsSize: Int,
        codeOffsets: IntArray,
        callerClassIdx: Int,
        applyStringIdx: Int,
        mapPutMethodIdx: Int,
    ): CodePatch? {
        if (previous1Opcode != 0x70 || previous2Opcode != 0x22) return null
        if (previous1Start < 0 || previous2Start < 0) return null
        if (callOffset - previous1Start != 6 || previous1Start - previous2Start != 4) return null

        val callWord0 = dex.u2(callOffset)
        if (((callWord0 ushr 12) and 0xF) != 3) return null

        val callRegs = dex.u2(callOffset + 4)
        val mapReg = callRegs and 0xF
        val keyReg = (callRegs ushr 4) and 0xF
        val lambdaReg = (callRegs ushr 8) and 0xF
        if (((callRegs ushr 12) and 0xF) != 0) return null
        if (mapReg >= registersSize || keyReg >= registersSize ||
            lambdaReg >= registersSize
        ) {
            return null
        }

        val lambdaDest = (dex.u2(previous2Start) ushr 8) and 0xF
        val lambdaTypeIdx = dex.u2(previous2Start + 2)
        if (lambdaDest != lambdaReg || lambdaTypeIdx !in typeDescriptors.indices) return null

        val initMethodIdx = dex.u2(previous1Start + 2)
        if (initMethodIdx !in 0 until methodIdsSize) return null
        if (dex.u2(methodIdsOff + initMethodIdx * 8) != lambdaTypeIdx) return null
        val initRegs = dex.u2(previous1Start + 4)
        if ((initRegs and 0xF) != lambdaReg) return null

        val nextOffset = callOffset + 6
        if (nextOffset + 2 > codeEnd) return null
        if ((source[nextOffset].toInt() and 0xFF) != 0x0c) return null
        val resultReg = (dex.u2(nextOffset) ushr 8) and 0xFF
        if (resultReg >= registersSize || resultReg > 0xF) return null

        var applyMethodIdx = -1
        for (i in 0 until methodIdsSize) {
            val offset = methodIdsOff + i * 8
            if (dex.u2(offset) != lambdaTypeIdx) continue
            if (dex.u4(offset + 4) != applyStringIdx) continue

            val proto = dex.protoAt(protoIdsOff, dex.u2(offset + 2))
            if (proto.parameterTypeIdxs.size == 1 &&
                isReferenceType(typeDescriptors, proto.returnTypeIdx) &&
                isReferenceType(typeDescriptors, proto.parameterTypeIdxs[0])
            ) {
                applyMethodIdx = i
                break
            }
        }
        if (applyMethodIdx < 0) return null

        val applyCodeOff = codeOffsets[applyMethodIdx]
        if (applyCodeOff <= 0) return null
        val applyInsnsSize = dex.u4(applyCodeOff + 12)
        if (applyInsnsSize <= 0) return null
        val applyStart = applyCodeOff + 16
        val applyEndLong = applyStart.toLong() + applyInsnsSize.toLong() * 2L
        if (applyStart < 0 || applyEndLong > source.size.toLong()) return null
        val applyEnd = applyEndLong.toInt()

        var bodyMethodIdx = -1
        var offset = applyStart
        while (offset < applyEnd) {
            val opcode = source[offset].toInt() and 0xFF
            val next = instructionEnd(dex, offset, applyEnd)
            if (next <= offset) return null

            if (opcode == 0x71 || opcode == 0x77) {
                val argCount = if (opcode == 0x71) {
                    (dex.u2(offset) ushr 12) and 0xF
                } else {
                    (dex.u2(offset) ushr 8) and 0xFF
                }
                if (argCount == 1) {
                    val candidate = dex.u2(offset + 2)
                    if (candidate in 0 until methodIdsSize &&
                        next + 4 <= applyEnd &&
                        (source[next].toInt() and 0xFF) == 0x0c &&
                        (source[next + 2].toInt() and 0xFF) == 0x11
                    ) {
                        val proto = dex.protoAt(
                            protoIdsOff,
                            dex.u2(methodIdsOff + candidate * 8 + 2),
                        )
                        if (proto.parameterTypeIdxs.size == 1 &&
                            isReferenceType(typeDescriptors, proto.returnTypeIdx) &&
                            isReferenceType(typeDescriptors, proto.parameterTypeIdxs[0])
                        ) {
                            bodyMethodIdx = candidate
                            break
                        }
                    }
                }
            }
            offset = next
        }
        if (bodyMethodIdx < 0) return null
        // Keep the inlined call in the same class so a private synthetic factory stays accessible.
        if (dex.u2(methodIdsOff + bodyMethodIdx * 8) != callerClassIdx) return null

        val patchOffset = previous2Start
        val patchEnd = patchOffset + 9 * 2
        if (patchOffset < 0 || patchEnd > codeEnd) return null

        val words = intArrayOf(
            0x1071, // invoke-static {key}, static factory
            bodyMethodIdx,
            keyReg,
            0x000c or (lambdaReg shl 8), // move-result-object lambda
            0x3072, // invoke-interface {map, key, lambda}, Map.put
            mapPutMethodIdx,
            (lambdaReg shl 8) or (keyReg shl 4) or mapReg,
            0x0007 or (resultReg shl 8) or (lambdaReg shl 12), // move-object result, lambda
            0x0000, // nop the original move-result-object
        )
        return CodePatch(patchOffset, words)
    }

    private fun instructionEnd(dex: DexReader, offset: Int, end: Int): Int {
        if (offset < 0 || offset + 2 > end) return -1
        val opcode = dex.u2(offset) and 0xFF
        if (opcode == 0x00) {
            if (offset + 4 <= end) {
                val ident = dex.u2(offset)
                when (ident) {
                    // packed-switch-payload: ident, size, first_key, size * target (4 bytes each).
                    0x0100 -> {
                        val size = dex.u2(offset + 2)
                        val result = offset.toLong() + 8L + size.toLong() * 4L
                        return if (result <= end.toLong()) result.toInt() else -1
                    }

                    // sparse-switch-payload: ident, size, size * key and size * target (4 bytes each).
                    0x0200 -> {
                        val size = dex.u2(offset + 2)
                        val result = offset.toLong() + 4L + size.toLong() * 8L
                        return if (result <= end.toLong()) result.toInt() else -1
                    }

                    0x0300 -> {
                        if (offset + 8 > end) return -1
                        val elementWidth = dex.u2(offset + 2)
                        val size = dex.u4(offset + 4)
                        if (size < 0) return -1
                        val dataBytes = elementWidth.toLong() * size.toLong()
                        val units = 4L + (dataBytes + 1L) / 2L
                        val result = offset.toLong() + units * 2L
                        return if (result <= end.toLong()) result.toInt() else -1
                    }
                }
            }
            return offset + 2
        }

        val units = when (opcode) {
            0x02, 0x05, 0x08, 0x13, 0x15, 0x16, 0x19, 0x1a,
            0x1c, 0x1f, 0x20, 0x22, 0x23, 0x29, 0x2d, 0x2e, 0x2f, 0x30, 0x31,
            in 0x32..0x3d, in 0x44..0x6d, in 0x90..0xaf, in 0xd0..0xe2,
            0xfe, 0xff -> 2

            0x03, 0x06, 0x09, 0x14, 0x17, 0x1b, 0x24, 0x25, 0x26,
            0x2a, 0x2b, 0x2c, in 0x6e..0x72, in 0x74..0x78,
            0xfc, 0xfd -> 3

            0x18 -> 5
            0xfa, 0xfb -> 4

            0x01, 0x04, 0x07, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
            0x10, 0x11, 0x12, 0x1d, 0x1e, 0x21, 0x27, 0x28,
            in 0x7b..0x8f, in 0xb0..0xcf -> 1

            else -> return -1
        }

        val result = offset.toLong() + units.toLong() * 2L
        return if (result <= end.toLong()) result.toInt() else -1
    }

    private fun isReferenceType(typeDescriptors: Array<String>, typeIdx: Int): Boolean {
        if (typeIdx < 0 || typeIdx >= typeDescriptors.size) return false
        val descriptor = typeDescriptors[typeIdx]
        return descriptor.startsWith("L") || descriptor.startsWith("[")
    }

    private class DexProto(
        val returnTypeIdx: Int,
        val parameterTypeIdxs: IntArray,
    )

    private class CodePatch(
        val offset: Int,
        val words: IntArray,
    )

    private class MethodPatchTarget(
        val methodIdx: Int,
        val forceInterface: Boolean,
    )

    private class DexReader(private val data: ByteArray) {
        fun u2(offset: Int): Int {
            if (offset < 0 || offset + 2 > data.size) {
                throw IllegalArgumentException("DEX read out of bounds: $offset")
            }
            return (data[offset].toInt() and 0xFF) or
                    ((data[offset + 1].toInt() and 0xFF) shl 8)
        }

        fun u4(offset: Int): Int {
            if (offset < 0 || offset + 4 > data.size) {
                throw IllegalArgumentException("DEX read out of bounds: $offset")
            }
            return (data[offset].toInt() and 0xFF) or
                    ((data[offset + 1].toInt() and 0xFF) shl 8) or
                    ((data[offset + 2].toInt() and 0xFF) shl 16) or
                    ((data[offset + 3].toInt() and 0xFF) shl 24)
        }

        fun isSectionValid(offset: Int, count: Int, itemSize: Int, limit: Int): Boolean {
            if (offset < 0 || count < 0) return false
            val end = offset.toLong() + count.toLong() * itemSize.toLong()
            return end <= limit.toLong()
        }

        fun stringAt(stringIdsOff: Int, index: Int): String {
            val stringDataOff = u4(stringIdsOff + index * 4)
            if (stringDataOff < 0 || stringDataOff >= data.size) {
                throw IllegalArgumentException("DEX string out of bounds: $stringDataOff")
            }

            val (_, dataOffset) = readUleb128(stringDataOff)
            var end = dataOffset
            while (end < data.size && data[end] != 0.toByte()) end++
            if (end >= data.size) {
                throw IllegalArgumentException("Unterminated DEX string at $stringDataOff")
            }
            return data.copyOfRange(dataOffset, end).toString(Charsets.UTF_8)
        }

        fun protoAt(protoIdsOff: Int, protoIdx: Int): DexProto {
            val offset = protoIdsOff + protoIdx * 12
            val returnTypeIdx = u4(offset + 4)
            val parametersOff = u4(offset + 8)
            if (parametersOff == 0) {
                return DexProto(returnTypeIdx, IntArray(0))
            }

            val size = u4(parametersOff)
            if (size < 0) {
                throw IllegalArgumentException("Invalid DEX prototype parameter count: $size")
            }
            val end = parametersOff.toLong() + 4L + size.toLong() * 2L
            if (parametersOff < 0 || end > data.size.toLong()) {
                throw IllegalArgumentException("DEX prototype parameters out of bounds: $parametersOff")
            }
            return DexProto(
                returnTypeIdx,
                IntArray(size) { index -> u2(parametersOff + 4 + index * 2) },
            )
        }

        fun readUleb128(start: Int): Pair<Int, Int> {
            var offset = start
            var result = 0
            var shift = 0
            while (true) {
                if (offset >= data.size) {
                    throw IllegalArgumentException("DEX uleb128 out of bounds: $start")
                }
                val byte = data[offset].toInt() and 0xFF
                offset++
                result = result or ((byte and 0x7F) shl shift)
                if ((byte and 0x80) == 0) return result to offset
                shift += 7
                if (shift >= 35) {
                    throw IllegalArgumentException("DEX uleb128 too long: $start")
                }
            }
        }

        fun methodKey(methodIdsOff: Int, index: Int): Long {
            val offset = methodIdsOff + index * 8
            return buildMethodKey(
                classIdx = u2(offset) and 0xFFFF,
                nameIdx = u4(offset + 4),
                protoIdx = u2(offset + 2) and 0xFFFF,
            )
        }
    }
}

private fun buildMethodKey(classIdx: Int, nameIdx: Int, protoIdx: Int): Long {
    return (classIdx.toLong() shl 48) or
            ((nameIdx.toLong() and 0xFFFF_FFFFL) shl 16) or
            (protoIdx.toLong() and 0xFFFFL)
}

private fun writeU2(target: ByteArray, offset: Int, value: Int) {
    target[offset] = (value and 0xFF).toByte()
    target[offset + 1] = ((value ushr 8) and 0xFF).toByte()
}

private fun writeU4(target: ByteArray, offset: Int, value: Int) {
    target[offset] = (value and 0xFF).toByte()
    target[offset + 1] = ((value ushr 8) and 0xFF).toByte()
    target[offset + 2] = ((value ushr 16) and 0xFF).toByte()
    target[offset + 3] = ((value ushr 24) and 0xFF).toByte()
}
