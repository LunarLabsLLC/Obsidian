package gg.scala.obsidian.android.ui.screen.signin

/**
 * @author Luna
 * @date 2026-12-25
 */
class SignInActions(
    val continueWithMoonstead: () -> Unit = {},
    val createAccount: () -> Unit = {},
    val startLogIn: () -> Unit = {},
    val retryConnect: () -> Unit = {},
    val cancel: () -> Unit = {},
    val accountId: (String) -> Unit = {},
    val secretKey: (String) -> Unit = {},
    val toggleSecretKey: () -> Unit = {},
    val logIn: () -> Unit = {},
    val scanKit: () -> Unit = {},
    val leaveScan: () -> Unit = {},
    val kitScanned: (ByteArray) -> Unit = {},
    val changeInstance: () -> Unit = {},
    val chooseSelfHosted: (Boolean) -> Unit = {},
    val address: (String) -> Unit = {},
    val checkAddress: () -> Unit = {},
    val useInstance: () -> Unit = {},
    val backToAddress: () -> Unit = {},
    val keepInstance: () -> Unit = {},
)
