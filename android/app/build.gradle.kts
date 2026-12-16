import groovy.json.JsonSlurper

plugins {
    alias(libs.plugins.android.application)
    alias(libs.plugins.kotlin.compose)
}

val designIcons = layout.projectDirectory.file("../../design/prototypes/shared/icons.js")
val brandResources = layout.projectDirectory.dir("../../assets/brand/platform/android/res")
val generatedResources = layout.buildDirectory.dir("generated/designRes")

val iconNames = listOf(
    "action.add", "action.close", "action.conceal", "action.confirm", "action.copy",
    "action.delete",
    "action.edit", "action.generate", "action.lock", "action.open", "action.regenerate", "action.reveal",
    "action.search", "action.settings", "chevron.down", "chevron.left", "field.note",
    "field.password", "field.url", "field.username", "item.login", "nav.all-items", "nav.security", "state.biometric",
    "status.danger", "status.info", "status.warning",
)

android {
    namespace = "gg.scala.obsidian.android"
    compileSdk = 37
    compileSdkMinor = 2
    buildToolsVersion = "37.0.0"
    ndkVersion = "30.0.16248370"

    defaultConfig {
        applicationId = "gg.scala.obsidian"
        minSdk = 34
        targetSdk = 36
        versionCode = 1
        versionName = "0.0.0"
        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
        ndk.abiFilters += listOf("arm64-v8a", "x86_64")
        buildConfigField("boolean", "SECURE_SCREENS", "true")
    }

    buildTypes.getByName("debug") {
        buildConfigField("boolean", "SECURE_SCREENS", "${providers.gradleProperty("obsidian.screenshots").orNull != "true"}")
    }

    buildTypes.getByName("release") {
        isMinifyEnabled = true
        isShrinkResources = true
        proguardFiles(getDefaultProguardFile("proguard-android-optimize.txt"), "proguard-rules.pro")
    }

    buildFeatures {
        buildConfig = true
        compose = true
    }

    sourceSets.getByName("main") {
        res.directories.add(brandResources.asFile.path)
        res.directories.add(generatedResources.get().asFile.path)
    }

    packaging {
        resources.excludes += setOf("META-INF/*.version", "META-INF/LICENSE*")
    }
}

dependencies {
    implementation(project(":core"))
    implementation(platform(libs.androidx.compose.bom))
    implementation(libs.androidx.activity.compose)
    implementation(libs.androidx.biometric)
    implementation(libs.androidx.compose.foundation)
    implementation(libs.androidx.compose.ui)
    implementation(libs.androidx.core.ktx)
    implementation(libs.androidx.lifecycle.runtime.compose)
    implementation(libs.androidx.lifecycle.viewmodel.compose)
    implementation(libs.kotlinx.coroutines.android)

    testImplementation(libs.kotlin.test.junit)
    testImplementation(libs.kotlinx.coroutines.test)

    androidTestImplementation(platform(libs.androidx.compose.bom))
    androidTestImplementation(libs.androidx.compose.ui.test.junit4)
    androidTestImplementation(libs.androidx.test.ext.junit)
    androidTestImplementation(libs.androidx.test.runner)
    debugImplementation(libs.androidx.compose.ui.test.manifest)
}

abstract class GenerateDesignDrawables : DefaultTask() {
    @get:InputFile
    abstract val icons: RegularFileProperty

    @get:Input
    abstract val names: ListProperty<String>

    @get:OutputDirectory
    abstract val target: DirectoryProperty

    @TaskAction
    fun generate() {
        val source = icons.get().asFile.readText()
        val drawables = target.get().dir("drawable").asFile
        drawables.deleteRecursively()
        drawables.mkdirs()
        val set = json(source, "OBSIDIAN_ICON_SET")
        val strokeWidth = set["strokeWidth"].toString()
        val shapes = json(source, "OBSIDIAN_ICONS")
        for (name in names.get()) {
            val nodes = shapes[name] ?: throw GradleException("no icon named $name in ${icons.get()}")
            drawables.resolve("${fileName(name)}.xml").writeText(stroked(nodes, strokeWidth))
        }
        @Suppress("UNCHECKED_CAST")
        val mark = json(source, "OBSIDIAN_MARKS").getValue("standard") as Map<String, Any>
        drawables.resolve("ic_mark.xml").writeText(filled(mark))
    }

    @Suppress("UNCHECKED_CAST")
    private fun json(source: String, global: String): Map<String, Any> {
        val start = source.indexOf("window.$global = ") + "window.$global = ".length
        val end = source.indexOf(";\n", start)
        return JsonSlurper().parseText(source.substring(start, end)) as Map<String, Any>
    }

    @Suppress("UNCHECKED_CAST")
    private fun stroked(nodes: Any, strokeWidth: String): String {
        val paths = (nodes as List<List<Any>>).map { node ->
            val tag = node[0] as String
            val attributes = node[1] as Map<String, String>
            val data = when (tag) {
                "path" -> attributes.getValue("d")
                "rect" -> rectangle(attributes)
                else -> throw GradleException("unsupported icon shape <$tag>")
            }
            """
            |    <path
            |        android:pathData="$data"
            |        android:strokeColor="#FFFFFFFF"
            |        android:strokeWidth="${attributes["stroke-width"] ?: strokeWidth}"
            |        android:strokeLineCap="round"
            |        android:strokeLineJoin="round" />
            """.trimMargin()
        }
        return vector(24, paths.joinToString("\n"))
    }

    private fun rectangle(attributes: Map<String, String>): String {
        val x = attributes.getValue("x").toDouble()
        val y = attributes.getValue("y").toDouble()
        val width = attributes.getValue("width").toDouble()
        val height = attributes.getValue("height").toDouble()
        val radius = attributes["rx"]?.toDouble() ?: 0.0
        return "M${x + radius},${y} h${width - 2 * radius} a$radius,$radius 0 0 1 $radius,$radius " +
            "v${height - 2 * radius} a$radius,$radius 0 0 1 ${-radius},$radius " +
            "h${-(width - 2 * radius)} a$radius,$radius 0 0 1 ${-radius},${-radius} " +
            "v${-(height - 2 * radius)} a$radius,$radius 0 0 1 $radius,${-radius} z"
    }

    private fun filled(mark: Map<String, Any>): String {
        val size = (mark.getValue("viewBox") as String).split(" ").last().toDouble().toInt()
        val path = """
        |    <path
        |        android:pathData="${mark.getValue("d")}"
        |        android:fillColor="#FFFFFFFF"
        |        android:fillType="evenOdd" />
        """.trimMargin()
        return vector(size, path)
    }

    private fun vector(viewport: Int, body: String): String = """
        |<?xml version="1.0" encoding="utf-8"?>
        |<vector xmlns:android="http://schemas.android.com/apk/res/android"
        |    android:width="24dp"
        |    android:height="24dp"
        |    android:viewportWidth="$viewport"
        |    android:viewportHeight="$viewport">
        |$body
        |</vector>
        |
    """.trimMargin()

    private fun fileName(name: String): String =
        "ic_" + name.replace('.', '_').replace('-', '_')
}

val generateDesignDrawables = tasks.register<GenerateDesignDrawables>("generateDesignDrawables") {
    icons.set(designIcons)
    names.set(iconNames)
    target.set(generatedResources)
}

tasks.named("preBuild") {
    dependsOn(generateDesignDrawables)
}
