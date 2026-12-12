package app.vigie.response

import android.service.quicksettings.Tile
import android.service.quicksettings.TileService
import app.vigie.VigieApp
import kotlinx.coroutines.launch

/** Tuile des réglages rapides : un appui coupe toutes les communications. */
class PanicTileService : TileService() {
    override fun onStartListening() {
        qsTile?.apply { state = Tile.STATE_INACTIVE; label = "Panique"; updateTile() }
    }

    override fun onClick() {
        val app = application as VigieApp
        qsTile?.apply { state = Tile.STATE_ACTIVE; updateTile() }
        app.scope.launch { app.responder.panic() }
    }
}
