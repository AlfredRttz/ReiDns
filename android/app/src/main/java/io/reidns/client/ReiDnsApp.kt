package io.reidns.client

import android.app.Application
import io.reidns.client.data.PreferencesRepo

class ReiDnsApp : Application() {
    lateinit var repo: PreferencesRepo
        private set

    override fun onCreate() {
        super.onCreate()
        repo = PreferencesRepo(this)
    }
}
