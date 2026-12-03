plugins {
    kotlin("jvm") version "2.4.21"
}

repositories {
    mavenCentral()
}

dependencies {
    testImplementation(kotlin("test"))
    testImplementation("net.java.dev.jna:jna:5.19.1")
}

val workspace = layout.projectDirectory.dir("../../../..")
val nativeDir = workspace.dir("target/debug")
val nativeLibrary = nativeDir.file(System.mapLibraryName("obsidian_ffi"))
val bindings = layout.buildDirectory.dir("generated/uniffi")

val buildNative = tasks.register<Exec>("buildNative") {
    workingDir = workspace.asFile
    commandLine("cargo", "build", "--locked", "-p", "obsidian-ffi", "--features", "bindgen")
}

val generateBindings = tasks.register<Exec>("generateBindings") {
    dependsOn(buildNative)
    workingDir = workspace.asFile
    inputs.file(nativeLibrary)
    outputs.dir(bindings)
    commandLine(
        nativeDir.file("uniffi-bindgen").asFile.path,
        "generate",
        "--library", nativeLibrary.asFile.path,
        "--language", "kotlin",
        "--no-format",
        "--out-dir", bindings.get().asFile.path,
    )
}

kotlin.sourceSets.named("test") {
    kotlin.srcDir(generateBindings)
}

tasks.test {
    inputs.file(nativeLibrary)
    useJUnitPlatform()
    jvmArgs("--enable-native-access=ALL-UNNAMED")
    systemProperty("jna.library.path", nativeDir.asFile.path)
    systemProperty("jna.tmpdir", layout.buildDirectory.dir("jna").get().asFile.path)
    testLogging {
        events("passed", "failed")
        exceptionFormat = org.gradle.api.tasks.testing.logging.TestExceptionFormat.FULL
    }
}
