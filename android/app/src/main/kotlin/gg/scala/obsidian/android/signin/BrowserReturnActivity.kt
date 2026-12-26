package gg.scala.obsidian.android.signin

import android.app.Activity
import android.content.Intent
import android.os.Bundle
import gg.scala.obsidian.android.ObsidianActivity

/**
 * @author Luna
 * @date 2026-12-25
 */
class BrowserReturnActivity : Activity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        BrowserReturn.put(intent.dataString)
        startActivity(
            Intent(this, ObsidianActivity::class.java).addFlags(
                Intent.FLAG_ACTIVITY_NEW_TASK or
                    Intent.FLAG_ACTIVITY_CLEAR_TOP or
                    Intent.FLAG_ACTIVITY_SINGLE_TOP,
            ),
        )
        finish()
    }
}
