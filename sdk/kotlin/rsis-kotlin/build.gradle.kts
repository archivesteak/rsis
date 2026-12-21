plugins {
    kotlin("jvm")
}

// Pure zero-external-runtime-dependency Kotlin library (only implicit kotlin-stdlib).
dependencies {
    testImplementation("junit:junit:4.13.2")
}

tasks.test {
    useJUnit()
}
