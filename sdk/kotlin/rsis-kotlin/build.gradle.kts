import com.vanniktech.maven.publish.JavadocJar
import com.vanniktech.maven.publish.KotlinJvm

plugins {
    kotlin("jvm")
    id("com.vanniktech.maven.publish")
    signing
}

// Pure zero-external-runtime-dependency Kotlin library (only implicit kotlin-stdlib).
dependencies {
    testImplementation("junit:junit:4.13.2")
}

tasks.test {
    useJUnit()
}

mavenPublishing {
    publishToMavenCentral(automaticRelease = true)
    if (project.hasProperty("signing.gnupg.keyName") || project.hasProperty("signingInMemoryKey")) {
        signAllPublications()
    }

    configure(
        KotlinJvm(
            javadocJar = JavadocJar.Empty(),
            sourcesJar = true,
        )
    )

    coordinates("io.github.archivesteak", "rsis-kotlin", project.version.toString())

    pom {
        name.set("RSIS Kotlin SDK")
        description.set("Zero-dependency Kotlin SDK for building, validating, and inspecting RSIS Windows installers (rsis-sdk/v1).")
        inceptionYear.set("2026")
        url.set("https://github.com/archivesteak/rsis")
        licenses {
            license {
                name.set("MIT License")
                url.set("https://opensource.org/licenses/MIT")
                distribution.set("https://opensource.org/licenses/MIT")
            }
        }
        developers {
            developer {
                id.set("archivesteak")
                name.set("archivesteak")
                url.set("https://github.com/archivesteak")
            }
        }
        scm {
            url.set("https://github.com/archivesteak/rsis")
            connection.set("scm:git:git://github.com/archivesteak/rsis.git")
            developerConnection.set("scm:git:ssh://git@github.com/archivesteak/rsis.git")
        }
    }
}

signing {
    if (project.hasProperty("signing.gnupg.keyName")) {
        useGpgCmd()
    }
}
