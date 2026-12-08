package com.qrshield.app.di

import android.content.Context
import androidx.datastore.core.DataStore
import androidx.datastore.preferences.core.Preferences
import androidx.datastore.preferences.preferencesDataStore
import androidx.room.Room
import com.qrshield.app.data.local.ScanHistoryDao
import com.qrshield.app.data.local.ScanHistoryDatabase
import com.qrshield.app.data.repository.OfflineOnlineReputationRepository
import com.qrshield.app.data.repository.ScanHistoryRepositoryImpl
import com.qrshield.app.data.repository.SettingsRepositoryImpl
import com.qrshield.app.data.wifi.WifiInspectorRepositoryImpl
import com.qrshield.app.domain.analyzer.GenericQrAnalyzer
import com.qrshield.app.domain.analyzer.PaymentQrAnalyzer
import com.qrshield.app.domain.analyzer.UrlQrAnalyzer
import com.qrshield.app.domain.analyzer.WifiQrAnalyzer
import com.qrshield.app.domain.repository.OnlineReputationRepository
import com.qrshield.app.domain.repository.ScanHistoryRepository
import com.qrshield.app.domain.repository.SettingsRepository
import com.qrshield.app.domain.repository.WifiInspectorRepository
import dagger.Binds
import dagger.Module
import dagger.Provides
import dagger.hilt.InstallIn
import dagger.hilt.android.qualifiers.ApplicationContext
import dagger.hilt.components.SingletonComponent
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import javax.inject.Qualifier
import javax.inject.Singleton

private val Context.settingsDataStore: DataStore<Preferences> by preferencesDataStore(name = "qr_shield_settings")

@Qualifier
@Retention(AnnotationRetention.BINARY)
annotation class IoDispatcher

@Qualifier
@Retention(AnnotationRetention.BINARY)
annotation class MainDispatcher

@Module
@InstallIn(SingletonComponent::class)
object AppModule {

    @Provides
    @IoDispatcher
    fun provideIoDispatcher(): CoroutineDispatcher = Dispatchers.IO

    @Provides
    @MainDispatcher
    fun provideMainDispatcher(): CoroutineDispatcher = Dispatchers.Main

    @Provides
    @Singleton
    fun provideDatabase(@ApplicationContext context: Context): ScanHistoryDatabase =
        Room.databaseBuilder(context, ScanHistoryDatabase::class.java, "qr_shield.db").build()

    @Provides
    fun provideScanHistoryDao(database: ScanHistoryDatabase): ScanHistoryDao =
        database.scanHistoryDao()

    @Provides
    @Singleton
    fun provideDataStore(@ApplicationContext context: Context): DataStore<Preferences> =
        context.settingsDataStore

    @Provides
    fun providePaymentQrAnalyzer(): PaymentQrAnalyzer = PaymentQrAnalyzer()

    @Provides
    fun provideWifiQrAnalyzer(): WifiQrAnalyzer = WifiQrAnalyzer()

    @Provides
    fun provideUrlQrAnalyzer(): UrlQrAnalyzer = UrlQrAnalyzer()

    @Provides
    fun provideGenericQrAnalyzer(): GenericQrAnalyzer = GenericQrAnalyzer()
}

@Module
@InstallIn(SingletonComponent::class)
abstract class RepositoryModule {

    @Binds
    @Singleton
    abstract fun bindScanHistoryRepository(impl: ScanHistoryRepositoryImpl): ScanHistoryRepository

    @Binds
    @Singleton
    abstract fun bindSettingsRepository(impl: SettingsRepositoryImpl): SettingsRepository

    @Binds
    @Singleton
    abstract fun bindWifiInspectorRepository(impl: WifiInspectorRepositoryImpl): WifiInspectorRepository

    @Binds
    @Singleton
    abstract fun bindOnlineReputationRepository(impl: OfflineOnlineReputationRepository): OnlineReputationRepository
}
