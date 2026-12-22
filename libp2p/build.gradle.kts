plugins {
    id("com.google.protobuf").version("0.9.4")
    id("me.champeau.jmh").version("0.7.3")
}

// https://docs.gradle.org/current/userguide/java_testing.html#ex-disable-publishing-of-test-fixtures-variants
val javaComponent = components["java"] as AdhocComponentWithVariants
javaComponent.withVariantsFromConfiguration(configurations["testFixturesApiElements"]) { skip() }
javaComponent.withVariantsFromConfiguration(configurations["testFixturesRuntimeElements"]) { skip() }

dependencies {
    api("io.netty:netty-common")
    api("io.netty:netty-buffer")
    api("io.netty:netty-transport")
    implementation("io.netty:netty-handler")
    implementation("io.netty:netty-codec-http")
    implementation("io.netty:netty-codec-protobuf")
    implementation("io.netty:netty-transport-classes-epoll")
    implementation("com.github.Peergos:netty")
    // OS-specific bindings
    implementation("io.netty:netty-tcnative-boringssl-static::linux-x86_64")
    implementation("io.netty:netty-tcnative-boringssl-static::linux-aarch_64")
    implementation("io.netty:netty-tcnative-boringssl-static::osx-x86_64")
    implementation("io.netty:netty-tcnative-boringssl-static::osx-aarch_64")
    implementation("io.netty:netty-tcnative-boringssl-static::windows-x86_64")

    api("com.google.protobuf:protobuf-java")

    implementation("com.github.multiformats:java-multibase")
    implementation("com.github.peergos:noise-java")

    implementation("org.bouncycastle:bcprov-jdk18on")
    implementation("org.bouncycastle:bcpkix-jdk18on")

    testImplementation(project(":tools:schedulers"))

    testFixturesApi("org.apache.logging.log4j:log4j-core")
    testFixturesImplementation(project(":tools:schedulers"))
    testFixturesImplementation("io.netty:netty-transport-classes-epoll")
    testFixturesImplementation("io.netty:netty-handler")
    testFixturesImplementation("org.junit.jupiter:junit-jupiter-api")

    jmhImplementation(project(":tools:schedulers"))
}

// Hybrid post-quantum QUIC key exchange in the tests, when they run on Java 21+ (agent15-pqc targets 21; on an older JVM
// its classes fail to load and break every QUIC handshake). It is not a dependency of the library, which targets 11.
// Not transitive: core agent15 already comes, under its older coordinates, with the QUIC fork.
if (JavaVersion.current() >= JavaVersion.VERSION_21) {
    dependencies {
        testRuntimeOnly("com.github.Peergos.agent15:agent15-pqc:051f70a8c4") { isTransitive = false }
    }
    configurations.testRuntimeClasspath {
        attributes { attribute(TargetJvmVersion.TARGET_JVM_VERSION_ATTRIBUTE, 21) }
    }
}

protobuf {
    protoc {
        artifact = "com.google.protobuf:protoc"
    }

    tasks["clean"].doFirst { delete(generatedFilesBaseDir) }

    idea {
        module {
            sourceDirs.add(file("$generatedFilesBaseDir/main/java"))
        }
    }
}
