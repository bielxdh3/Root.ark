package dev.rootark.android

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class OwnerPackageSecurityRegressionTest {
    @Test
    fun ownerPackageUriRejectsFileAppOwnedAndTraversalRoutes() {
        val appId = "dev.rootark.android"

        assertTrue(OwnerPackageUriPolicy.isSafeExternalDocumentUri(
            "content://com.android.providers.documents/document/primary%3ADownload%2Fowner.json", appId,
        ))
        assertFalse(OwnerPackageUriPolicy.isSafeExternalDocumentUri(
            "file:///data/user/0/dev.rootark.android/no_backup/owner-package.json", appId,
        ))
        assertFalse(OwnerPackageUriPolicy.isSafeExternalDocumentUri(
            "content://dev.rootark.android.ownerprovider/private/package.json", appId,
        ))
        assertFalse(OwnerPackageUriPolicy.isSafeExternalDocumentUri(
            "content://com.android.providers.documents/document/%2e%2e%2Fdata%2Fdata%2Fdev.rootark.android", appId,
        ))
        assertFalse(OwnerPackageUriPolicy.isSafeExternalDocumentUri(
            "content://com.android.providers.documents/data/user/0/dev.rootark.android/private.json", appId,
        ))
    }

    @Test
    fun documentPickerResultsAlwaysResolveToUnauthenticatedLoginRequests() {
        var cleared = 0
        var reads = 0
        val packageBytes = byteArrayOf(3, 1, 4)
        val cancelled = OwnerPackageImportFlow.resolve(
            resultOk = false,
            uri = "content://com.android.providers.documents/document/owner.json",
            origin = "https://files.example.org",
            username = "alice",
            readPackage = { reads++; packageBytes },
            clearPending = { cleared++ },
        )
        assertEquals("Importação do pacote cancelada.", cancelled.message)
        assertNull(cancelled.packageBytes)
        assertFalse(cancelled.preservePendingReauthentication)
        assertEquals(0, reads)
        assertEquals(1, cleared)

        val selected = OwnerPackageImportFlow.resolve(
            resultOk = true,
            uri = "content://com.android.providers.documents/document/owner.json",
            origin = "https://files.example.org",
            username = "alice",
            readPackage = { reads++; packageBytes },
            clearPending = { cleared++ },
        )
        assertEquals("Documento selecionado. Entre novamente na mesma conta para validar o pacote.", selected.message)
        assertEquals("https://files.example.org", selected.origin)
        assertEquals("alice", selected.username)
        assertArrayEquals(packageBytes, selected.packageBytes)
        assertTrue(selected.preservePendingReauthentication)
        assertEquals(1, reads)

        val rejected = OwnerPackageImportFlow.resolve(
            resultOk = true,
            uri = "content://com.android.providers.documents/document/owner.json",
            origin = "https://files.example.org",
            username = "alice",
            readPackage = { throw SecurityException("unsafe URI") },
            clearPending = { cleared++ },
        )
        assertEquals(
            "Pacote inválido ou identidade de hardware indisponível. O acesso protegido continua bloqueado.",
            rejected.message,
        )
        assertNull(rejected.packageBytes)
        assertFalse(rejected.preservePendingReauthentication)
        assertEquals(2, cleared)
    }
}
