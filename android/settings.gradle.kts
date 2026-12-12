pluginManagement {
    repositories {
        google()
        mavenCentral()
        gradlePluginPortal()
    }
}

dependencyResolutionManagement {
    repositoriesMode.set(RepositoriesMode.FAIL_ON_PROJECT_REPOS)
    repositories {
        google()
        mavenCentral()
        maven("https://jitpack.io")          // libsu (topjohnwu)
        maven("https://api.xposed.info/")    // API Xposed 82 (compileOnly, fournie par Vector à l'exécution)
    }
}

rootProject.name = "Vigie"
include(":app")
