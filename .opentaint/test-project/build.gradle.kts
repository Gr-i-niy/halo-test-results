plugins {
    java
}

java {
    sourceCompatibility = JavaVersion.VERSION_17
    targetCompatibility = JavaVersion.VERSION_17
}

repositories {
    mavenCentral()
}

dependencies {
    compileOnly(files("libs/opentaint-sast-test-util.jar"))
    compileOnly("org.springframework:spring-webflux:6.1.0")
    compileOnly("org.springframework:spring-web:6.1.0")
    compileOnly("io.projectreactor:reactor-core:3.6.0")
    compileOnly("commons-io:commons-io:2.15.1")
    compileOnly("org.yaml:snakeyaml:2.3")
    compileOnly("org.apache.lucene:lucene-queryparser:9.8.0")
    compileOnly("org.apache.lucene:lucene-core:9.8.0")
    compileOnly("org.thymeleaf:thymeleaf:3.1.2.RELEASE")
}
