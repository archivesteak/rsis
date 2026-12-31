plugins {
    kotlin("jvm")
    `java-gradle-plugin`
    id("com.gradle.plugin-publish")
}

dependencies {
    api(project(":rsis-kotlin"))
    testImplementation("junit:junit:4.13.2")
}

gradlePlugin {
    website.set("https://github.com/archivesteak/rsis")
    vcsUrl.set("https://github.com/archivesteak/rsis.git")
    plugins {
        create("rsisInstaller") {
            id = "io.github.archivesteak.rsis"
            implementationClass = "dev.rsis.gradle.RsisGradlePlugin"
            displayName = "RSIS Installer Plugin"
            description = "Build, validate, and inspect RSIS Windows installers from Gradle Kotlin DSL."
            tags.set(listOf("rsis", "installer", "windows", "packaging", "nsis"))
        }
    }
}

tasks.test {
    useJUnit()
}
