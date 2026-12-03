buildscript {
    repositories {
        mavenCentral()
    }
    dependencies {
        classpath("org.jetbrains.kotlin:kotlin-gradle-plugin:2.4.21")
    }
}

plugins {
    id("com.android.application") version "9.5.3"
}

val ndkVersionPinned = "30.0.16248370"
val spikes = layout.projectDirectory.dir("../..")
val rustLibs = layout.buildDirectory.dir("rustJniLibs")
val bindings = layout.buildDirectory.dir("generated/uniffi")

android {
    namespace = "gg.scala.obsidian.spike"
    compileSdk = 37
    ndkVersion = ndkVersionPinned
    buildToolsVersion = "36.0.0"

    defaultConfig {
        applicationId = "gg.scala.obsidian.spike"
        minSdk = 34
        targetSdk = 35
        versionCode = 1
        versionName = "0.0.0-s2"
        ndk.abiFilters += listOf("x86_64", "arm64-v8a")
    }

    buildTypes.getByName("release") {
        isMinifyEnabled = true
        proguardFiles(getDefaultProguardFile("proguard-android-optimize.txt"), "proguard-rules.pro")
        signingConfig = signingConfigs.getByName("debug")
    }

    sourceSets.getByName("main") {
        jniLibs.directories.add(rustLibs.get().asFile.path)
        kotlin.directories.add(bindings.get().asFile.path)
    }

    packaging {
        jniLibs.excludes += "**/libobsidian_ffi.so"
    }
}

dependencies {
    implementation("androidx.credentials:credentials:1.6.0")
    implementation("androidx.webkit:webkit:1.18.0")
    implementation("net.java.dev.jna:jna:5.19.1@aar")
}

val buildRust = tasks.register<Exec>("buildRust") {
    workingDir = spikes.asFile
    environment("ANDROID_NDK_HOME", "${System.getenv("ANDROID_HOME")}/ndk/$ndkVersionPinned")
    commandLine(
        "cargo", "ndk", "-t", "x86_64", "-t", "arm64-v8a", "-P", "34",
        "-o", rustLibs.get().asFile.path,
        "build", "--locked", "--release", "-p", "s2-android-core", "--lib",
    )
}

val generateBindings = tasks.register<Exec>("generateBindings") {
    dependsOn(buildRust)
    workingDir = spikes.asFile
    outputs.dir(bindings)
    commandLine(
        "cargo", "run", "--locked", "-q", "-p", "s2-android-core", "--features", "bindgen",
        "--bin", "uniffi-bindgen", "--",
        "generate", "--library", rustLibs.get().file("x86_64/libs2_core.so").asFile.path,
        "--language", "kotlin", "--no-format", "--out-dir", bindings.get().asFile.path,
    )
}

tasks.named("preBuild") {
    dependsOn(generateBindings)
}
