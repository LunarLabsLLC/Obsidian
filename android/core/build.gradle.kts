plugins {
    alias(libs.plugins.android.library)
}

val ndkVersionPinned = "30.0.16248370"
val workspace = layout.projectDirectory.dir("../..")
val rustLibs = layout.buildDirectory.dir("rustJniLibs")
val bindings = layout.buildDirectory.dir("generated/uniffi")
val abis = listOf("arm64-v8a", "x86_64")
val cargoFiles = listOf("Cargo.toml", "Cargo.lock", "rust-toolchain.toml", ".cargo/config.toml")
    .map(workspace::file)
val rustSources = workspace.dir("core/crates").asFileTree.matching {
    include("**/*.rs", "**/Cargo.toml", "**/*.udl")
    exclude("**/build/**", "**/target/**", "**/.gradle/**")
}

android {
    namespace = "gg.scala.obsidian.android.core"
    compileSdk = 37
    compileSdkMinor = 2
    buildToolsVersion = "37.0.0"
    ndkVersion = ndkVersionPinned

    defaultConfig {
        minSdk = 34
        consumerProguardFiles("consumer-rules.pro")
    }

    sourceSets.getByName("main") {
        jniLibs.directories.add(rustLibs.get().asFile.path)
        kotlin.directories.add(bindings.get().asFile.path)
    }
}

dependencies {
    api(libs.jna) { artifact { type = "aar" } }
    implementation(libs.androidx.core.ktx)
    implementation(libs.okhttp)
}

val buildRust = tasks.register<Exec>("buildRust") {
    workingDir = workspace.asFile
    inputs.files(cargoFiles).withPropertyName("cargoFiles")
    inputs.files(rustSources).withPropertyName("rustSources")
    inputs.property("abis", abis)
    environment("ANDROID_NDK_HOME", "${System.getenv("ANDROID_HOME")}/ndk/$ndkVersionPinned")
    outputs.dir(rustLibs)
    commandLine(
        buildList {
            add("cargo")
            add("ndk")
            abis.forEach {
                add("-t")
                add(it)
            }
            addAll(listOf("-P", "34", "-o", rustLibs.get().asFile.path))
            addAll(listOf("build", "--locked", "--profile", "android-release"))
            addAll(listOf("-p", "obsidian-ffi", "--lib"))
        },
    )
}

val generateBindings = tasks.register<Exec>("generateBindings") {
    workingDir = workspace.asFile
    inputs.files(buildRust).withPropertyName("rustLibs")
    inputs.files(cargoFiles).withPropertyName("cargoFiles")
    inputs.files(rustSources).withPropertyName("rustSources")
    outputs.dir(bindings)
    commandLine(
        "cargo", "run", "--locked", "-q", "-p", "obsidian-ffi", "--features", "bindgen",
        "--bin", "uniffi-bindgen", "--",
        "generate",
        "--library", rustLibs.get().dir(abis.last()).file("libobsidian_ffi.so").asFile.path,
        "--language", "kotlin", "--no-format", "--out-dir", bindings.get().asFile.path,
    )
}

tasks.named("preBuild") {
    dependsOn(generateBindings)
}
