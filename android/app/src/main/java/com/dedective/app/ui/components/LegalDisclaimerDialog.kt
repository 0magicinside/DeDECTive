package com.dedective.app.ui.components

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import com.dedective.app.R
import com.dedective.app.ui.theme.RfColors

@Composable
fun LegalDisclaimerDialog(
    onAccept: () -> Unit,
    onDecline: () -> Unit
) {
    AlertDialog(
        onDismissRequest = { /* Mandatory legal acknowledgement */ },
        containerColor = RfColors.CardBg,
        titleContentColor = RfColors.PrimaryText,
        textContentColor = RfColors.MutedText,
        icon = {
            Icon(
                imageVector = Icons.Filled.Warning,
                contentDescription = null,
                tint = RfColors.Amber
            )
        },
        title = {
            Text(
                text = stringResource(R.string.disclaimer_title),
                style = MaterialTheme.typography.titleLarge
            )
        },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Text(
                    text = stringResource(R.string.disclaimer_body_1),
                    style = MaterialTheme.typography.bodyMedium,
                    color = RfColors.PrimaryText
                )
                Text(
                    text = stringResource(R.string.disclaimer_body_2),
                    style = MaterialTheme.typography.bodySmall,
                    color = RfColors.MutedText
                )
                Spacer(modifier = Modifier.height(2.dp))
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.End,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text(
                        text = "Controlled lab / test use only",
                        style = MaterialTheme.typography.labelSmall,
                        color = RfColors.Amber
                    )
                }
            }
        },
        confirmButton = {
            Button(
                onClick = onAccept,
                colors = ButtonDefaults.buttonColors(containerColor = RfColors.SlateBlue),
                modifier = Modifier.testTag("disclaimer_accept_button")
            ) {
                Text(stringResource(R.string.accept))
            }
        },
        dismissButton = {
            OutlinedButton(
                onClick = onDecline,
                modifier = Modifier.testTag("disclaimer_decline_button")
            ) {
                Text(stringResource(R.string.decline), color = RfColors.MutedText)
            }
        }
    )
}
