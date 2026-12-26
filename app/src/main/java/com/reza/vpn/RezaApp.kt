package com.reza.vpn

import android.app.Application
import com.reza.vpn.data.Repo

class RezaApp : Application() {
    override fun onCreate() {
        super.onCreate()
        Repo.init(this)
    }
}
