# Ares

Desarrollo Ares para crear y aplicar parches de archivos en Windows y Linux. Si corriges los subtítulos de un MKV, puedes enviar un parche a quienes ya tengan el episodio. Con el original y el parche podrán reconstruir el MKV corregido.

## Instalación

Descarga el paquete de tu sistema en [**Releases**](https://github.com/Kiterowx/Ares/releases/latest). Distribuyo Ares 0.4.1 sin firma de editor. Antes de abrir el paquete, confirma la huella de `SHA256SUMS.txt` por un canal independiente y compara el SHA-256 de la descarga con el valor de la lista.

- **Windows 10 u 11 x64**. Instala el MSI en tu cuenta o extrae el ZIP portátil y abre `Ares.exe`. Para usar la consola, ejecuta `.\ares-cli.exe --help`.
- **Linux x64 o ARM64**. Extrae el `tar.gz` y conserva ambos ejecutables en la misma carpeta. Ejecuta `./Ares-desktop` para abrir la interfaz o `./ares --help` para consultar los comandos. Necesitas glibc 2.28 o posterior y `/proc`. La interfaz requiere GTK 3.24.

## Aplicar un parche

1. En **Aplicar**, selecciona el parche y el archivo original de la edición que indique el autor. Elige un nombre nuevo para el resultado.
2. Si el parche es `.ares`, confirma el ID público del autor por un canal independiente e introdúcelo completo. Para `.xdelta`, introduce el SHA-256 que publicó el autor para el **archivo final**.
3. Pulsa **Verificar** y, si la comprobación termina sin errores, **Aplicar parche**.

## Crear un parche

En **Crear**, selecciona el original, la versión corregida y la ruta del parche. Para firmar un parche `.ares`, crea antes tu identidad en **Identidad**. Elige `.xdelta` si necesitas compatibilidad con xdelta3.

Indica qué versión del original se necesita y publica el SHA-256 del resultado. Para `.ares`, comparte también tu ID público.

## Compilación

Escribí el motor en [Blood 0.0.23](https://github.com/anomalyco/blood/blob/v0.0.23/README.md), que sigue en fase **pre-alpha**. Los paquetes ya incluyen el motor compilado.

Usa Python 3.12 o posterior, Blood 0.0.23 con su biblioteca estándar y OpenSSL 3.5 con soporte para ML-DSA-65. Ejecuta los comandos desde la raíz del repositorio con rutas de salida nuevas.

### Windows x64

Abre PowerShell en un entorno de desarrollo MSVC x64 con Clang, `lld-link` y `rc.exe` del SDK de Windows. Ajusta las rutas de las cabeceras y de la biblioteca estática de OpenSSL para MSVC.

```powershell
$crypto = @('-I', 'C:\OpenSSL\include', '--libcrypto', 'C:\OpenSSL\lib\libcrypto.lib')
python -B scripts\build.py --target windows-x64 @crypto --gui -o build\windows\Ares.exe
python -B scripts\build.py --target windows-x64 @crypto -o build\windows\ares-cli.exe
```

Para generar el instalador, instala WiX 5.0.2 y .NET 8 y ejecuta `python -B scripts\msi.py build\windows`.

### Linux

Instala Clang, las cabeceras de OpenSSL y `libcrypto`. Para la interfaz necesitas además `pkg-config`, un compilador C17 y las cabeceras de GTK 3.24. Compila primero el motor, ya que la interfaz incorpora su SHA-256. En ARM64 sustituye `linux-x64` por `linux-arm64`.

```sh
BLOOD_CC=clang python3 -B scripts/build.py --target linux-x64 -o build/linux-x64/ares
python3 -B scripts/desktop.py build/linux-x64/ares -o build/linux-x64/Ares-desktop
```

### Compilación cruzada

Usa un sistema POSIX con Zig 0.16.0, Perl y GNU Make. Trabaja en una ruta sin espacios y descarga el archivo oficial de [OpenSSL 3.5.10](https://github.com/openssl/openssl/releases/tag/openssl-3.5.10). Este ejemplo genera el motor para Linux ARM64.

```sh
python3 -B scripts/openssl.py /ruta/openssl-3.5.10.tar.gz --target linux-arm64 -o build/ssl
python3 -B scripts/build.py --target linux-arm64 --zig \
  -I build/ssl/linux-arm64/include -I build/ssl/openssl-3.5.10/include \
  --libcrypto build/ssl/linux-arm64/libcrypto.a -o build/linux-arm64/ares
```

## Licencia

Publico mi código de Ares bajo la [licencia MIT](LICENSE). Los [componentes de terceros](THIRD-PARTY-NOTICES.txt) conservan sus propias licencias.
