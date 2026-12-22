import io.github.keiyoushi.gradle.api.ContentWarning

plugins {
    alias(kei.plugins.extension)
}

keiyoushi {
    name = "KlikManga"
    versionCode = 6
    contentWarning = ContentWarning.SAFE
    theme = "madara"

    source {
        lang = "id"
        baseUrl = "https://v1.klikmanga.net"
    }
}
