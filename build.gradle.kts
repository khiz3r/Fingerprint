import com.github.jengelman.gradle.plugins.shadow.tasks.ShadowJar

plugins {
    kotlin("jvm") version "1.9.24"
    id("com.gradleup.shadow") version "8.3.11"
}

group = "com.mlower.fingerprint"
version = "1.0.0"

repositories {
    mavenCentral()
}

dependencies {
    // Montoya API — bundled jar supplied alongside this project (montoya-api-2026.2.jar).
    // compileOnly because Burp Suite itself provides this class at runtime; we must not
    // shade/shadow it into the fat jar.
    compileOnly(files("libs/montoya-api-2026.2.jar"))

    // JSON parsing for the bundled technologies.json ruleset. This one DOES need to be
    // shaded into the extension jar since Burp won't provide it.
    implementation("com.google.code.gson:gson:2.11.0")

    testImplementation(kotlin("test"))
}

kotlin {
    jvmToolchain(21)
}

tasks.test {
    useJUnitPlatform()
}

tasks.named<ShadowJar>("shadowJar") {
    archiveBaseName.set("fingerprint-extension")
    archiveClassifier.set("")
    archiveVersion.set(project.version.toString())
    // Only gson needs to be merged in; montoya-api is compileOnly and never bundled.
    mergeServiceFiles()
}

// `./gradlew shadowJar` produces build/libs/fingerprint-extension-1.0.0.jar
// That single fat jar is what gets loaded into Burp Suite (Extensions -> Add).
tasks.build {
    dependsOn(tasks.named("shadowJar"))
}
