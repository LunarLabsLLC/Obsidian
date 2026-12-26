package gg.scala.obsidian.android.ui.screen.signin

import android.Manifest
import android.content.pm.PackageManager
import android.view.SurfaceHolder
import android.view.SurfaceView
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.aspectRatio
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalConfiguration
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import androidx.compose.ui.viewinterop.AndroidView
import gg.scala.obsidian.android.BuildConfig
import gg.scala.obsidian.android.scan.KitCamera
import gg.scala.obsidian.android.ui.theme.Space

private const val VIEWFINDER_SHARE = 0.55f

@Composable
fun ScanKitScreen(onBack: () -> Unit, onScanned: (ByteArray) -> Unit) {
    val context = LocalContext.current
    var allowed by remember {
        mutableStateOf(context.checkSelfPermission(Manifest.permission.CAMERA) == PackageManager.PERMISSION_GRANTED)
    }
    var problem by remember { mutableStateOf<String?>(null) }
    val ask = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) { granted ->
        allowed = granted
        if (!granted) problem = "Obsidian cannot use the camera. Allow it in Android settings, or type the keys."
    }
    LaunchedEffect(Unit) { if (!allowed) ask.launch(Manifest.permission.CAMERA) }
    SignInPage(title = "Scan your recovery kit", back = "Back", onBack = onBack) {
        Passage(
            value = "Point the camera at the QR code in your recovery kit.",
            modifier = Modifier.padding(top = Space.medium),
        )
        val shown = problem
        if (shown != null) {
            FailureNotice(shown, Modifier.padding(top = Space.medium))
        } else if (allowed) {
            Viewfinder(onScanned) { problem = "The camera did not open. Try again, or type the keys." }
        }
    }
}

@Composable
private fun Viewfinder(onScanned: (ByteArray) -> Unit, onFailure: () -> Unit) {
    val context = LocalContext.current
    val camera = remember { KitCamera(context, onScanned, onFailure) }
    DisposableEffect(camera) { onDispose(camera::close) }
    val across = camera.frame.width.toFloat() / camera.frame.height
    AndroidView(
        factory = {
            SurfaceView(it).apply {
                setSecure(BuildConfig.SECURE_SCREENS)
                holder.setFixedSize(camera.frame.width, camera.frame.height)
                holder.addCallback(object : SurfaceHolder.Callback {
                    private var opened = false

                    override fun surfaceCreated(holder: SurfaceHolder) = Unit

                    override fun surfaceChanged(holder: SurfaceHolder, format: Int, width: Int, height: Int) {
                        if (opened || width != camera.frame.width || height != camera.frame.height) return
                        opened = true
                        camera.open(holder.surface)
                    }

                    override fun surfaceDestroyed(holder: SurfaceHolder) = camera.close()
                })
            }
        },
        modifier = Modifier
            .padding(top = Space.medium)
            .heightIn(max = LocalConfiguration.current.screenHeightDp.dp * VIEWFINDER_SHARE)
            .aspectRatio(if (camera.turned) 1 / across else across),
    )
}
