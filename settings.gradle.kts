rootProject.name = "mdoc-interop"

dependencyResolutionManagement {
    repositoriesMode = RepositoriesMode.FAIL_ON_PROJECT_REPOS
    repositories {
        // Maven Central only, deliberately. Multipaz used to publish to Google's Maven and
        // its installation docs still say to add google(); it moved to Central at 0.97.1
        // (Google's copy stops at 0.97.0, February 2026). Verified 2026-08-28 against both
        // maven-metadata.xml files. One repository is one supply chain to reason about.
        mavenCentral()
    }
}
