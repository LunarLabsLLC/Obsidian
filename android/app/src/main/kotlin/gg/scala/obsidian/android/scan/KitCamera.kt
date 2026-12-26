package gg.scala.obsidian.android.scan

import android.annotation.SuppressLint
import android.content.Context
import android.graphics.ImageFormat
import android.hardware.camera2.CameraAccessException
import android.hardware.camera2.CameraCaptureSession
import android.hardware.camera2.CameraCharacteristics
import android.hardware.camera2.CameraDevice
import android.hardware.camera2.CameraManager
import android.hardware.camera2.CaptureRequest
import android.hardware.camera2.params.OutputConfiguration
import android.hardware.camera2.params.SessionConfiguration
import android.media.Image
import android.media.ImageReader
import android.os.Handler
import android.os.HandlerThread
import android.os.Looper
import android.util.Size
import android.view.Surface
import java.util.concurrent.Executor

/**
 * @author Luna
 * @date 2026-12-25
 */
class KitCamera(
    context: Context,
    private val onCode: (ByteArray) -> Unit,
    private val onFailure: () -> Unit,
) : AutoCloseable {
    private val cameras = context.getSystemService(CameraManager::class.java)
    private val main = Handler(Looper.getMainLooper())
    private val thread = HandlerThread("kit-camera").apply { start() }
    private val handler = Handler(thread.looper)
    private val id = choose()
    private var device: CameraDevice? = null
    private var closed = false
    val frame: Size = id?.let(::frameOf) ?: Size(FRAME_WIDTH, FRAME_HEIGHT)
    val turned: Boolean = id != null && quarterTurned(id, context.display.rotation)
    private val reader = ImageReader.newInstance(frame.width, frame.height, ImageFormat.YUV_420_888, 2)

    @SuppressLint("MissingPermission")
    fun open(preview: Surface) {
        handler.post {
            if (closed) return@post
            try {
                cameras.openCamera(requireNotNull(id), Executor(handler::post), Watch(preview))
            } catch (_: CameraAccessException) {
                fail()
            } catch (_: IllegalArgumentException) {
                fail()
            } catch (_: SecurityException) {
                fail()
            }
        }
    }

    override fun close() {
        handler.post {
            closed = true
            device?.close()
            reader.close()
            thread.quitSafely()
        }
    }

    private fun fail() {
        if (!closed) main.post(onFailure)
    }

    private fun choose(): String? = try {
        cameras.cameraIdList.run {
            firstOrNull { facing(it) == CameraCharacteristics.LENS_FACING_BACK } ?: firstOrNull()
        }
    } catch (_: CameraAccessException) {
        null
    }

    private fun facing(camera: String): Int? =
        cameras.getCameraCharacteristics(camera).get(CameraCharacteristics.LENS_FACING)

    private fun frameOf(camera: String): Size? =
        cameras.getCameraCharacteristics(camera)
            .get(CameraCharacteristics.SCALER_STREAM_CONFIGURATION_MAP)
            ?.getOutputSizes(ImageFormat.YUV_420_888)
            ?.filter { it.width <= FRAME_WIDTH && it.height <= FRAME_HEIGHT }
            ?.maxByOrNull { it.width * it.height }

    private fun quarterTurned(camera: String, rotation: Int): Boolean {
        val sensor = cameras.getCameraCharacteristics(camera).get(CameraCharacteristics.SENSOR_ORIENTATION) ?: 0
        return (sensor / QUARTER + rotation) % 2 != 0
    }

    private fun read(image: Image): String? {
        val plane = image.planes.first()
        val luminance = ByteArray(plane.rowStride * image.height)
        plane.buffer.get(luminance, 0, minOf(plane.buffer.remaining(), luminance.size))
        return readKitCode(luminance, plane.rowStride, image.width, image.height).also { luminance.fill(0) }
    }

    private inner class Watch(private val preview: Surface) : CameraDevice.StateCallback() {
        override fun onOpened(camera: CameraDevice) {
            device = camera
            if (closed) return camera.close()
            reader.setOnImageAvailableListener({ source ->
                val code = source.acquireLatestImage()?.use(::read)
                if (code != null && !closed) {
                    closed = true
                    main.post { onCode(code.toByteArray()) }
                }
            }, handler)
            try {
                val request = camera.createCaptureRequest(CameraDevice.TEMPLATE_PREVIEW).apply {
                    addTarget(preview)
                    addTarget(reader.surface)
                    set(CaptureRequest.CONTROL_AF_MODE, CaptureRequest.CONTROL_AF_MODE_CONTINUOUS_PICTURE)
                }
                camera.createCaptureSession(
                    SessionConfiguration(
                        SessionConfiguration.SESSION_REGULAR,
                        listOf(OutputConfiguration(preview), OutputConfiguration(reader.surface)),
                        Executor(handler::post),
                        Repeat(request.build()),
                    ),
                )
            } catch (_: CameraAccessException) {
                fail()
            } catch (_: IllegalArgumentException) {
                fail()
            } catch (_: IllegalStateException) {
                fail()
            }
        }

        override fun onDisconnected(camera: CameraDevice) {
            camera.close()
            fail()
        }

        override fun onError(camera: CameraDevice, error: Int) {
            camera.close()
            fail()
        }
    }

    private inner class Repeat(private val request: CaptureRequest) : CameraCaptureSession.StateCallback() {
        override fun onConfigured(session: CameraCaptureSession) {
            try {
                session.setRepeatingRequest(request, null, handler)
            } catch (_: CameraAccessException) {
                fail()
            } catch (_: IllegalStateException) {
                fail()
            }
        }

        override fun onConfigureFailed(session: CameraCaptureSession) = fail()
    }

    private companion object {
        const val FRAME_WIDTH = 1280
        const val FRAME_HEIGHT = 960
        const val QUARTER = 90
    }
}
