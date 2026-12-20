# Applied to apps that use :tunnel when they shrink their code with R8.

# libalpha_android.so finds its functions by class and method name (JNI).
-keep class io.github.asofwar.protocolalpha.tunnel.NativeBridge {
    native <methods>;
}
