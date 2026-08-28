import kotlinx.kover.gradle.plugin.dsl.AggregationType
import kotlinx.kover.gradle.plugin.dsl.CoverageUnit
import org.jetbrains.kotlin.gradle.dsl.JvmTarget

plugins {
    alias(libs.plugins.kotlin.jvm)
    alias(libs.plugins.kover)
    // The CLI is the integration seam (this.i @ue3o4e), and a seam nobody can execute is not one.
    // `./gradlew installDist` produces build/install/mdoc-interop/bin/mdoc-verify with every
    // dependency beside it -- which is what the README tells a Python consumer to call.
    application
}

group = "com.bakobo"
version = "0.0.0"

kotlin {
    // JDK 25 rather than the safer-sounding 21: see this.i @oxixis. Kotlin 2.3.0 lifted the
    // jvmTarget ceiling to 25, and nothing outside a CLI boundary consumes these class files.
    jvmToolchain(25)
    compilerOptions {
        jvmTarget.set(JvmTarget.JVM_25)
        allWarningsAsErrors.set(true)
    }
}

dependencies {
    implementation(libs.multipaz)
    implementation(libs.coroutines.core)
    implementation(libs.serialization.json)
    testImplementation(kotlin("test"))
}

application {
    mainClass.set("com.bakobo.mdoc.CliKt")
    applicationName = "mdoc-verify"
}

tasks.test {
    useJUnitPlatform()
    // The door and suite censuses read this repo's own sources. Resolving "src/main/kotlin" against
    // the JVM working directory would make them pass vacuously from the wrong cwd -- a guard that
    // silently stops guarding. Handed the path explicitly, and the tests refuse to run without it.
    systemProperty("mdoc.projectDir", projectDir.absolutePath)
    testLogging { showStandardStreams = false }
}

kover {
    reports {
        verify {
            rule {
                bound {
                    minValue.set(100)
                    coverageUnits.set(CoverageUnit.BRANCH)
                    aggregationForGroup.set(AggregationType.COVERED_PERCENTAGE)
                }
            }
        }
    }
}

// The coverage gate fires on every local `check`, not only in CI. A gate you only meet on the
// server is a gate you discover you have failed after you have already asked someone to look.
tasks.named("check") { dependsOn(tasks.named("koverVerify")) }
