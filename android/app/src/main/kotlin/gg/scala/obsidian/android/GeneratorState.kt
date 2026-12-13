package gg.scala.obsidian.android

internal const val MIN_PASSWORD_LENGTH = 8
internal const val MAX_PASSWORD_LENGTH = 64

/**
 * @author Luna
 * @date 2026-12-13
 */
data class GeneratorOptions(
    val length: Int = 20,
    val uppercase: Boolean = true,
    val digits: Boolean = true,
    val symbols: Boolean = true,
)

/**
 * @author Luna
 * @date 2026-12-13
 */
data class GeneratorState(
    val editor: Boolean,
    val options: GeneratorOptions = GeneratorOptions(),
    val ready: Boolean = false,
    val failed: Boolean = false,
    val revealed: String? = null,
    val copied: Boolean = false,
)
