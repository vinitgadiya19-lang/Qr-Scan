package com.qrshield.app.presentation.history

import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import androidx.lifecycle.ViewModel
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.viewModelScope
import com.qrshield.app.domain.model.AnalysisResult
import com.qrshield.app.domain.model.QrCategory
import com.qrshield.app.domain.model.RiskLevel
import com.qrshield.app.domain.repository.ScanHistoryRepository
import com.qrshield.app.presentation.theme.ShieldShapes
import dagger.hilt.android.lifecycle.HiltViewModel
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.flatMapLatest
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.launch
import javax.inject.Inject

data class HistoryUiState(
    val query: String = "",
    val selectedCategory: QrCategory? = null,
    val selectedRisk: RiskLevel? = null,
    val items: List<AnalysisResult> = emptyList()
)

@OptIn(ExperimentalCoroutinesApi::class)
@HiltViewModel
class HistoryViewModel @Inject constructor(
    private val repository: ScanHistoryRepository
) : ViewModel() {
    private val query = MutableStateFlow("")
    private val category = MutableStateFlow<QrCategory?>(null)
    private val risk = MutableStateFlow<RiskLevel?>(null)

    val uiState: StateFlow<HistoryUiState> = combine(query, category, risk) { q, c, r ->
        Triple(q, c, r)
    }.flatMapLatest { (q, c, r) ->
        repository.observeHistory(q, c, r).combine(
            MutableStateFlow(Triple(q, c, r))
        ) { items, filters ->
            HistoryUiState(
                query = filters.first,
                selectedCategory = filters.second,
                selectedRisk = filters.third,
                items = items
            )
        }
    }.stateIn(viewModelScope, SharingStarted.WhileSubscribed(5000), HistoryUiState())

    fun onQueryChange(value: String) {
        query.value = value
    }

    fun onCategoryFilter(value: QrCategory?) {
        category.value = if (category.value == value) null else value
    }

    fun onRiskFilter(value: RiskLevel?) {
        risk.value = if (risk.value == value) null else value
    }

    fun deleteItem(id: String) = viewModelScope.launch { repository.deleteById(id) }
    fun clearAll() = viewModelScope.launch { repository.clearAll() }
}

@Composable
fun HistoryScreen(
    viewModel: HistoryViewModel,
    darkTheme: Boolean,
    onOpenResult: (String) -> Unit
) {
    val state by viewModel.uiState.collectAsStateWithLifecycle()

    Column(
        modifier = Modifier
            .fillMaxSize()
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Text("Scan History", style = MaterialTheme.typography.displaySmall)
            if (state.items.isNotEmpty()) {
                OutlinedButton(
                    onClick = viewModel::clearAll,
                    shape = ShieldShapes.Pill,
                    modifier = Modifier.height(48.dp)
                ) {
                    Text("Clear all")
                }
            }
        }

        OutlinedTextField(
            value = state.query,
            onValueChange = viewModel::onQueryChange,
            label = { Text("Search scans") },
            modifier = Modifier.fillMaxWidth(),
            singleLine = true
        )

        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            listOf(QrCategory.PAYMENT, QrCategory.WIFI, QrCategory.OTHER).forEach { cat ->
                FilterChip(
                    selected = state.selectedCategory == cat,
                    onClick = { viewModel.onCategoryFilter(cat) },
                    label = { Text(cat.toString().substringAfterLast('.')) }
                )
            }
        }

        if (state.items.isEmpty()) {
            Text("No scans match your filters yet.", style = MaterialTheme.typography.bodyMedium)
        } else {
            LazyColumn(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                items(state.items, key = { it.id }) { item ->
                    Card(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clickable { onOpenResult(item.id) },
                        shape = ShieldShapes.Card,
                        border = ShieldShapes.cardBorder(darkTheme),
                        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface)
                    ) {
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(14.dp),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Column(modifier = Modifier.weight(1f)) {
                                Text(
                                    "${item.riskLevel.name} · ${item.threatScore}%",
                                    style = MaterialTheme.typography.labelLarge
                                )
                                Text(item.summary, style = MaterialTheme.typography.titleMedium)
                            }
                            IconButton(onClick = { viewModel.deleteItem(item.id) }) {
                                Icon(Icons.Default.Delete, contentDescription = "Delete scan")
                            }
                        }
                    }
                }
            }
        }
    }
}
