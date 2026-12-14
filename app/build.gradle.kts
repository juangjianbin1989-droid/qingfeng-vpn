plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
}
// 版本号单点：CoreRuntime.kt AppVersion，gradle/build-manual/UA 都读它
val coreRuntime = file("src/main/java/com/jianbin/vpn/CoreRuntime.kt").readText()
val appVersionName = Regex("const val NAME = \"([^\"]+)\"")
    .find(coreRuntime)!!.groupValues[1]
val appVersionCode = Regex("const val CODE = (\d+)")
    .find(coreRuntime)!!.groupValues[1].toInt()
android {
    namespace = "com.jianbin.vpn"
    compileSdk = 34
    defaultConfig {
        applicationId = "com.jianbin.vpn"
        minSdk = 26
        targetSdk = 34
        versionCode = appVersionCode
        versionName = appVersionName
    }
    buildTypes { release { isMinifyEnabled = false } }
    compileOptions { sourceCompatibility = JavaVersion.VERSION_17; targetCompatibility = JavaVersion.VERSION_17 }
    kotlinOptions { jvmTarget = "17" }
    packaging { resources.excludes += "/META-INF/{AL2.0,LGPL2.1}" }
}
dependencies {
    // 正式打包走 build-manual.sh（libbox aar 不在 Maven）；gradle 仅作
    // IDE/依赖参考，不声明未使用的 Compose 依赖防误导
    implementation("com.wireguard.android:tunnel:1.0.20250531")
    implementation("com.google.zxing:core:3.5.3")
    implementation("androidx.annotation:annotation:1.9.1")
    testImplementation("junit:junit:4.13.2")
    testImplementation("org.json:json:20240303")
}
