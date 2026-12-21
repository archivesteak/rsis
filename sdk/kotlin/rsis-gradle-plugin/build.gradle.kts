plugins {
    kotlin("jvm")
    `java-gradle-plugin`
}

dependencies {
    api(project(":rsis-kotlin"))
    testImplementation("junit:junit:4.13.2")
}

gradlePlugin {
    plugins {
        create("rsisInstaller") {
            id = "io.github.archivesteak.rsis"
            implementationClass = "dev.rsis.gradle.RsisGradlePlugin"
            displayName = "RSIS Installer Plugin"
            description = "Build, validate, and inspect RSIS Windows installers from Gradle Kotlin DSL."
        }
    }
}

tasks.test {
    useJUnit()
}
