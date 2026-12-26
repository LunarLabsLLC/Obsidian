package gg.scala.obsidian.android.scan

import com.google.zxing.BarcodeFormat
import com.google.zxing.qrcode.QRCodeWriter
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull

/**
 * @author Luna
 * @date 2026-12-25
 */
class KitCodeTest {
    @Test
    fun aPaddedCameraFrameWithACodeIsReadAndAnEmptyOneIsNot() {
        val payload = "obsidian-kit:1?account=a734029c81df4b029e51f6a06b7c1e32"
        val code = QRCodeWriter().encode(payload, BarcodeFormat.QR_CODE, WIDTH, HEIGHT)
        val frame = ByteArray(STRIDE * HEIGHT) { index ->
            val x = index % STRIDE
            if (x < WIDTH && code.get(x, index / STRIDE)) 20 else 230.toByte()
        }
        assertEquals(payload, readKitCode(frame, STRIDE, WIDTH, HEIGHT))
        assertNull(readKitCode(ByteArray(STRIDE * HEIGHT) { 90 }, STRIDE, WIDTH, HEIGHT))
    }

    private companion object {
        const val WIDTH = 640
        const val HEIGHT = 480
        const val STRIDE = 704
    }
}
