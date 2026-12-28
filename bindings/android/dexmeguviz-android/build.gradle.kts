import java.security.MessageDigest
import org.gradle.external.javadoc.StandardJavadocDocletOptions

plugins {
    alias(libs.plugins.android.library)
    `maven-publish`
    signing
}

val publicationVersion = providers.gradleProperty("meguviz.version").orElse("1.2.0")
val centralStagingDir = providers.gradleProperty("centralStagingDir").orElse("../../build/central-staging")
val signCentral = providers.gradleProperty("meguviz.sign").map {
    require(it == "true" || it == "false") { "meguviz.sign must be true or false" }
    it == "true"
}.orElse(false)

val enableAndroidPersistent = providers.gradleProperty("dmg.persistent").orNull?.let {
    require(it == "true" || it == "false") { "dmg.persistent must be true or false" }
    it == "true"
} ?: false

// Opt-in fast-scanner stage timing; mirrors the DMG_STAGE_TIMING CMake option.
val enableStageTiming = providers.gradleProperty("dmg.stageTiming").orNull?.let {
    require(it == "true" || it == "false") { "dmg.stageTiming must be true or false" }
    it == "true"
} ?: false

dependencies {
    // The host supplies the Kotlin stdlib; never embed or publish it as a runtime dependency.
    compileOnly(libs.kotlin.stdlib) { isTransitive = false }
}

java {
    toolchain {
        languageVersion = JavaLanguageVersion.of(17)
    }
}

dependencyLocking {
    lockMode = LockMode.STRICT
}
configurations.matching { it.name == "releaseRuntimeClasspath" }.configureEach {
    resolutionStrategy.activateDependencyLocking()
}

tasks.register("verifyNoExternalRuntime") {
    val runtimeClasspath = configurations.named("releaseRuntimeClasspath")
    doLast {
        check(runtimeClasspath.get().files.isEmpty()) {
            "Android runtime dependencies must be explicitly reviewed before use"
        }
    }
}

tasks.register("verifyHostProvidedStdlib") {
    val compileClasspath = configurations.named("releaseCompileClasspath")
    val expectedKotlin = libs.versions.kotlin.get()
    doLast {
        val artifacts = compileClasspath.get().resolvedConfiguration.resolvedArtifacts
        val stdlib = artifacts.single { it.moduleVersion.id.group == "org.jetbrains.kotlin" && it.name == "kotlin-stdlib" }
        check(stdlib.moduleVersion.id.version == expectedKotlin)
        val sha = MessageDigest.getInstance("SHA-256").digest(stdlib.file.readBytes())
            .joinToString("") { "%02x".format(it.toInt() and 255) }
        check(sha == "6163cdd7e635d01bf9f0329f9b4e7f67bb46454497c235e82d129fee470183a7") { "unexpected cached Kotlin stdlib SHA-256" }
    }
}

tasks.matching { it.name == "compileReleaseKotlin" }.configureEach {
    dependsOn("verifyHostProvidedStdlib")
}

tasks.matching { it.name == "preReleaseBuild" }.configureEach {
    dependsOn("verifyNoExternalRuntime")
}

android {
    namespace = "io.github.jichuo1.dexmeguviz"
    enableKotlin = true
    compileSdk {
        version = release(37) {
            minorApiLevel = 2
        }
    }
    buildToolsVersion = "37.0.0"
    ndkVersion = "30.0.16248370"

    defaultConfig {
        minSdk = 27
        ndk {
            abiFilters += setOf("arm64-v8a", "armeabi-v7a")
        }
        externalNativeBuild {
            cmake {
                arguments += listOf("-DDMG_BUILD_TESTS=OFF", "-DDMG_WITH_SQLITE=OFF", "-DANDROID_STL=c++_static")
                if (gradle.startParameter.taskNames.any { it.contains("Central", ignoreCase = true) })
                    arguments += "-DDMG_INFLATE_LIBDEFLATE=ON"
                arguments += if (enableAndroidPersistent) "-DDMG_ANDROID_PERSISTENT_FACTS=ON" else "-DDMG_ANDROID_PERSISTENT_FACTS=OFF"
                // Always pass an explicit value: a sticky CMakeCache entry from an
                // earlier instrumented build must not leak timing/log code into a
                // default build of the same build directory.
                arguments += if (enableStageTiming) "-DDMG_STAGE_TIMING=ON" else "-DDMG_STAGE_TIMING=OFF"
                targets += "dexmeguviz_android"
            }
        }
        consumerProguardFiles("consumer-rules.pro")
        if (enableAndroidPersistent) consumerProguardFiles("persistent-consumer.pro")
    }
    externalNativeBuild {
        cmake {
            path = file("CMakeLists.txt")
            version = "4.1.2"
        }
    }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    publishing {
        singleVariant("release") {
            withSourcesJar()
            withJavadocJar()
        }
    }
}

// AGP 9 variant API avoids the legacy AndroidLibrarySourceSet cast.
if (enableAndroidPersistent) {
    androidComponents {
        onVariants(selector().all()) { variant ->
            variant.sources.java?.addStaticSourceDirectory("src/persistent/java")
        }
    }
}

// Isolated local proof only; this repository is inside the build directory.
publishing {
    publications {
        register<MavenPublication>("localProbe") {
            groupId = "io.github.jichuo1.dexmeguviz"
            artifactId = "dexmeguviz-android"
            version = publicationVersion.get()
            afterEvaluate { from(components["release"]) }
        }
    }
    publications {
        register<MavenPublication>("central") {
            groupId = "io.github.jichuo1.dexmeguviz"
            artifactId = "dexmeguviz-android"
            version = publicationVersion.get()
            afterEvaluate { from(components["release"]) }
            pom {
                name = "DexMeguviz Android"
                description = "C++20 DEX query engine with explicit Java/Kotlin and JNI bindings for Android."
                url = "https://github.com/Meguvizarchic/DexMeguviz"
                licenses { license { name = "The Apache License, Version 2.0"; url = "https://www.apache.org/licenses/LICENSE-2.0.txt" } }
                developers { developer { id = "jichuo1"; name = "jichuo1"; url = "https://github.com/jichuo1" } }
                scm {
                    url = "https://github.com/Meguvizarchic/DexMeguviz"
                    connection = "scm:git:https://github.com/Meguvizarchic/DexMeguviz.git"
                    developerConnection = "scm:git:ssh://git@github.com/Meguvizarchic/DexMeguviz.git"
                }
            }
        }
    }
    repositories {
        maven { name = "probe"; url = uri(layout.buildDirectory.dir("probe-repository")) }
        maven { name = "CentralStaging"; url = uri(rootProject.file(centralStagingDir.get())) }
    }
}


// The Central coordinate has one canonical profile. Experimental persistent or
// instrumented binaries must never overwrite it with a second set of bytes.
val verifyCentralProfile = tasks.register("verifyCentralProfile") {
    dependsOn("verifyNoExternalRuntime", "verifyHostProvidedStdlib", "assembleRelease")
    doLast {
        check(!enableAndroidPersistent && !enableStageTiming) {
            "Central publication requires dmg.persistent=false and dmg.stageTiming=false"
        }
        val caches = fileTree(".cxx") { include("RelWithDebInfo/**/CMakeCache.txt") }.files
        for (abi in listOf("arm64-v8a", "armeabi-v7a")) {
            val selected = caches.filter { it.parentFile.name == abi }
            check(selected.isNotEmpty()) { "Missing current CMake cache for $abi" }
            check(selected.any { cache ->
                val text = cache.readText()
                listOf("DMG_INFLATE_LIBDEFLATE:BOOL=ON", "DMG_STAGE_TIMING:BOOL=OFF",
                    "DMG_ANDROID_PERSISTENT_FACTS:BOOL=OFF", "DMG_WITH_SQLITE:BOOL=OFF").all { text.lineSequence().contains(it) }
            }) { "Central profile mismatch for $abi (libdeflate ON, persistent/timing/SQLite OFF required)" }
        }
    }
}
tasks.withType<Javadoc>().configureEach {
    isFailOnError = true
    options.encoding = "UTF-8"
    (options as StandardJavadocDocletOptions).addStringOption("Xdoclint:none", "-quiet")
}
tasks.matching { it.name == "publishCentralPublicationToCentralStagingRepository" }.configureEach {
    dependsOn(verifyCentralProfile)
}
if (signCentral.get()) {
    signing {
        useGpgCmd()
        sign(publishing.publications["central"])
    }
}


// Reuse the project's published license texts and preserve native dependency notices.
val dexProjectDir = rootProject.file("../..")
val releaseLicenseDirectory = layout.buildDirectory.dir("generated/release-licenses")
val releaseLicenseResources = tasks.register<Copy>("releaseLicenseResources") {
    from(dexProjectDir) { include("LICENSE", "NOTICE", "THIRD_PARTY_NOTICES"); into("META-INF") }
    // AGP filters generic META-INF/LICENSE/NOTICE; retain byte-identical namespaced copies.
    from(dexProjectDir) { include("LICENSE", "NOTICE"); into("META-INF/licenses/DexMeguviz") }
    from(File(dexProjectDir, "third_party/miniz")) { include("LICENSE"); into("META-INF/licenses/miniz") }
    from(File(dexProjectDir, "third_party/libdeflate")) { include("COPYING"); into("META-INF/licenses/libdeflate") }
    from(File(dexProjectDir, "third_party/sqlite")) { include("UPSTREAM-NOTICE.txt"); into("META-INF/licenses/sqlite") }
    into(releaseLicenseDirectory)
}
androidComponents {
    onVariants(selector().all()) { variant ->
        variant.sources.resources?.addStaticSourceDirectory(releaseLicenseDirectory.get().asFile.path)
    }
}
// Static resource directories carry no producer, so every AGP task reading them needs the edge.
val javaResourceTask = Regex("(process|compress).*JavaRes")
tasks.matching { javaResourceTask.matches(it.name) }.configureEach { dependsOn(releaseLicenseResources) }
tasks.withType<Jar>().configureEach {
    dependsOn(releaseLicenseResources)
    from(releaseLicenseDirectory)
}
tasks.matching { it.name == "sourceReleaseJar" }.configureEach {
    (this as Jar).from(dexProjectDir) {
        include("CMakeLists.txt", "cmake/**", "include/**", "src/**", "third_party/**", "LICENSE", "NOTICE", "THIRD_PARTY_NOTICES")
        into("native")
    }
}
