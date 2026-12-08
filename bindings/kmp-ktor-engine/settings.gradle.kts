// Copyright 2026 Anapaya Systems

pluginManagement {
    includeBuild("build-logic")
    repositories {
        google {
            content {
                includeGroupByRegex("com\\.android.*")
                includeGroupByRegex("com\\.google.*")
                includeGroupByRegex("androidx.*")
            }
        }
        gradlePluginPortal()
        mavenCentral()
    }
}

dependencyResolutionManagement {
    repositories {
        google {
            content {
                includeGroupByRegex("com\\.android.*")
                includeGroupByRegex("com\\.google.*")
                includeGroupByRegex("androidx.*")
            }
        }
        mavenCentral()
        // The Kotlin side of rustls-platform-verifier. Only the build needs
        // it: the engine bundles its classes.
        //
        // The group exists only in this repository, so Gradle asks no other
        // repository for it. If Gradle asks Maven Central first, an error
        // such as HTTP 429 fails the build: Gradle tries the next repository
        // only after a 404.
        exclusiveContent {
            forRepository {
                maven("https://github.com/rustls/rustls-platform-verifier/raw/maven-archive/android-release-support/maven/")
            }
            filter { includeGroup("org.rustls") }
        }
    }
}

rootProject.name = "ktor-scion"

include(":ktor-client-scion")
include(":ktor-client-scion-testing")

include(":hello-scion")
project(":hello-scion").projectDir = file("samples/hello-scion")
include(":app-testing")
project(":app-testing").projectDir = file("samples/app-testing")
