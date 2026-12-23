package dev.rootark.android

import java.net.URI
import java.nio.file.FileSystems
import java.util.Locale

internal data class OwnerPackageLoginRequest(
    val message: String,
    val origin: String = "",
    val username: String = "",
    val packageBytes: ByteArray? = null,
    val preservePendingReauthentication: Boolean = false,
)

internal object OwnerPackageImportFlow {
    fun resolve(
        resultOk: Boolean,
        uri: String?,
        origin: String?,
        username: String?,
        readPackage: (String) -> ByteArray,
        clearPending: () -> Unit,
    ): OwnerPackageLoginRequest {
        if (!resultOk || uri == null || origin == null || username == null) {
            clearPending()
            return OwnerPackageLoginRequest("Importação do pacote cancelada.")
        }
        return try {
            OwnerPackageLoginRequest(
                "Documento selecionado. Entre novamente na mesma conta para validar o pacote.",
                origin,
                username,
                readPackage(uri),
                preservePendingReauthentication = true,
            )
        } catch (_: Exception) {
            clearPending()
            OwnerPackageLoginRequest(
                "Pacote inválido ou identidade de hardware indisponível. O acesso protegido continua bloqueado.",
            )
        }
    }
}

internal object OwnerPackageUriPolicy {
    fun isSafeExternalDocumentUri(uriText: String, applicationId: String): Boolean {
        val uri = runCatching { URI(uriText) }.getOrNull() ?: return false
        if (uri.isOpaque || !uri.scheme.equals("content", ignoreCase = true)) return false
        val authority = uri.rawAuthority ?: return false
        if (authority.isBlank() || authority.any { it == '@' || it == ':' || it == '%' || it.isWhitespace() }) {
            return false
        }
        val normalizedAuthority = authority.lowercase(Locale.ROOT)
        val normalizedApplicationId = applicationId.lowercase(Locale.ROOT)
        if (normalizedAuthority == normalizedApplicationId ||
            normalizedAuthority.startsWith("$normalizedApplicationId.")
        ) return false
        val path = uri.path ?: return false
        val normalizedPath = runCatching { FileSystems.getDefault().getPath(path).normalize() }.getOrNull()
            ?: return false
        if (normalizedPath.startsWith("/data")) return false
        if (path.split('/').any { it == "." || it == ".." }) return false
        return true
    }
}
