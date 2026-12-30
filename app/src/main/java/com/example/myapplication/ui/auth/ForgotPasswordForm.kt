package com.example.myapplication.ui.auth

import androidx.activity.compose.BackHandler
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.defaultMinSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.filled.LockReset
import androidx.compose.material.icons.filled.Send
import androidx.compose.material.icons.filled.Visibility
import androidx.compose.material.icons.filled.VisibilityOff
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.focus.FocusDirection
import androidx.compose.ui.platform.LocalFocusManager
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.example.myapplication.R
import com.example.myapplication.data.model.CloudAuthPolicy
import com.example.myapplication.data.model.CloudProvider
import com.example.myapplication.ui.components.TurnstileWidget
import com.example.myapplication.ui.theme.GeistFontFamily
import com.example.myapplication.ui.theme.SpaceMonoFontFamily

@Composable
fun ForgotPasswordForm(
    initialEmail: String,
    showCodeForm: Boolean,
    isDarkTheme: Boolean,
    loading: Boolean,
    cooldownSeconds: Int,
    turnstileResetTrigger: Int,
    cloudProvider: CloudProvider,
    onClearError: () -> Unit,
    onRequestResetCode: (email: String, turnstileToken: String, onCompleted: () -> Unit) -> Unit,
    onSubmitResetPassword: (email: String, code: String, newPassword: String) -> Unit,
    onToggleStep: (showCodeForm: Boolean) -> Unit,
    onTurnstileError: (String) -> Unit,
    onBackToSignIn: () -> Unit
) {
    BackHandler {
        if (showCodeForm) onToggleStep(false) else onBackToSignIn()
    }

    var email by rememberSaveable(initialEmail) { mutableStateOf(initialEmail) }
    var otpCode by remember { mutableStateOf("") }
    var newPassword by remember { mutableStateOf("") }
    var confirmPassword by remember { mutableStateOf("") }
    var newPasswordVisible by rememberSaveable { mutableStateOf(false) }
    var confirmPasswordVisible by rememberSaveable { mutableStateOf(false) }
    var turnstileToken by remember { mutableStateOf<String?>(null) }

    val focusManager = LocalFocusManager.current

    LaunchedEffect(turnstileResetTrigger) {
        if (turnstileResetTrigger > 0) {
            turnstileToken = null
        }
    }

    val cleanEmail = email.trim()
    val isEmailValid = isValidAuthEmail(cleanEmail)
    val mountTurnstile = CloudAuthPolicy.shouldMountTurnstile(cloudProvider)

    val isRequestEnabled = !loading &&
        cooldownSeconds == 0 &&
        isEmailValid &&
        (!mountTurnstile || !turnstileToken.isNullOrBlank())

    val isCodeValid = otpCode.length == 6 && otpCode.all { it.isDigit() }
    val isPasswordValid = newPassword.length in 6..128
    val passwordsMatch = newPassword.isNotEmpty() && newPassword == confirmPassword
    val isResetEnabled = !loading && isEmailValid && isCodeValid && isPasswordValid && passwordsMatch

    fun submitReset() {
        if (!isResetEnabled) return
        focusManager.clearFocus()
        onSubmitResetPassword(cleanEmail, otpCode, newPassword)
    }

    Column(modifier = Modifier.fillMaxWidth()) {
        AuthFieldLabel(text = stringResource(R.string.auth_email_label))
        OutlinedTextField(
            value = email,
            onValueChange = {
                email = it
                onClearError()
            },
            placeholder = { Text("you@example.com", fontFamily = GeistFontFamily) },
            modifier = Modifier
                .fillMaxWidth()
                .testTag("forgot_email_input"),
            singleLine = true,
            shape = RoundedCornerShape(10.dp),
            keyboardOptions = KeyboardOptions(
                keyboardType = KeyboardType.Email,
                imeAction = if (showCodeForm) ImeAction.Next else ImeAction.Done
            ),
            keyboardActions = KeyboardActions(
                onNext = { focusManager.moveFocus(FocusDirection.Down) },
                onDone = { focusManager.clearFocus() }
            ),
            colors = authOutlinedFieldColors()
        )
        if (email.isNotEmpty() && !isEmailValid) {
            Text(
                text = stringResource(R.string.auth_invalid_email),
                fontFamily = GeistFontFamily,
                fontSize = 11.5.sp,
                color = MaterialTheme.colorScheme.error,
                modifier = Modifier.padding(top = 4.dp)
            )
        }

        if (!showCodeForm) {
            Spacer(modifier = Modifier.height(14.dp))

            if (mountTurnstile) {
                Surface(
                    modifier = Modifier.fillMaxWidth(),
                    shape = RoundedCornerShape(12.dp),
                    color = MaterialTheme.colorScheme.surfaceContainerLow,
                    border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant)
                ) {
                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(12.dp),
                        verticalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        Text(
                            text = stringResource(R.string.auth_security_check_label),
                            fontFamily = GeistFontFamily,
                            fontSize = 12.5.sp,
                            fontWeight = FontWeight.Medium,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                        TurnstileWidget(
                            resetTrigger = turnstileResetTrigger,
                            onToken = { token -> turnstileToken = token },
                            onExpired = { turnstileToken = null },
                            onError = { msg ->
                                turnstileToken = null
                                onTurnstileError(msg)
                            },
                            isDarkTheme = isDarkTheme,
                            modifier = Modifier.testTag("forgot_turnstile_widget")
                        )
                    }
                }
                Spacer(modifier = Modifier.height(16.dp))
            }

            Button(
                onClick = {
                    val token = turnstileToken ?: ""
                    focusManager.clearFocus()
                    onRequestResetCode(cleanEmail, token) {
                        turnstileToken = null
                    }
                },
                enabled = isRequestEnabled,
                shape = RoundedCornerShape(12.dp),
                colors = ButtonDefaults.buttonColors(
                    containerColor = MaterialTheme.colorScheme.primaryContainer,
                    contentColor = MaterialTheme.colorScheme.onPrimaryContainer,
                    disabledContainerColor = MaterialTheme.colorScheme.surfaceContainerHigh,
                    disabledContentColor = MaterialTheme.colorScheme.onSurfaceVariant
                ),
                modifier = Modifier
                    .fillMaxWidth()
                    .height(48.dp)
                    .testTag("forgot_send_code_button")
            ) {
                if (loading) {
                    CircularProgressIndicator(
                        modifier = Modifier.size(18.dp),
                        strokeWidth = 2.dp,
                        color = MaterialTheme.colorScheme.onPrimaryContainer
                    )
                    Spacer(modifier = Modifier.width(8.dp))
                    Text(
                        text = stringResource(R.string.auth_sending_code),
                        fontFamily = GeistFontFamily,
                        fontWeight = FontWeight.SemiBold,
                        fontSize = 14.sp
                    )
                } else {
                    Icon(
                        imageVector = Icons.Default.Send,
                        contentDescription = null,
                        modifier = Modifier.size(16.dp)
                    )
                    Spacer(modifier = Modifier.width(8.dp))
                    Text(
                        text = if (cooldownSeconds > 0) {
                            stringResource(R.string.auth_send_reset_code_cooldown, cooldownSeconds)
                        } else {
                            stringResource(R.string.auth_send_reset_code)
                        },
                        fontFamily = GeistFontFamily,
                        fontWeight = FontWeight.SemiBold,
                        fontSize = 14.sp
                    )
                }
            }

            Spacer(modifier = Modifier.height(8.dp))

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.Center
            ) {
                TextButton(
                    onClick = { onToggleStep(true) },
                    contentPadding = PaddingValues(horizontal = 8.dp, vertical = 4.dp),
                    modifier = Modifier
                        .defaultMinSize(minHeight = 48.dp)
                        .testTag("forgot_have_code_button")
                ) {
                    Text(
                        text = stringResource(R.string.auth_already_have_reset_code),
                        fontFamily = GeistFontFamily,
                        fontSize = 12.5.sp,
                        fontWeight = FontWeight.Medium,
                        color = MaterialTheme.colorScheme.primary
                    )
                }
            }
        } else {
            Spacer(modifier = Modifier.height(14.dp))

            AuthFieldLabel(text = stringResource(R.string.auth_reset_code_label))
            OutlinedTextField(
                value = otpCode,
                onValueChange = { raw ->
                    otpCode = raw.filter { it.isDigit() }.take(6)
                    onClearError()
                },
                placeholder = {
                    Text(text = "000000", fontFamily = SpaceMonoFontFamily)
                },
                textStyle = MaterialTheme.typography.bodyLarge.copy(
                    fontFamily = SpaceMonoFontFamily,
                    letterSpacing = 3.sp
                ),
                modifier = Modifier
                    .fillMaxWidth()
                    .testTag("forgot_otp_input"),
                singleLine = true,
                shape = RoundedCornerShape(10.dp),
                keyboardOptions = KeyboardOptions(
                    keyboardType = KeyboardType.Number,
                    imeAction = ImeAction.Next
                ),
                keyboardActions = KeyboardActions(
                    onNext = { focusManager.moveFocus(FocusDirection.Down) }
                ),
                colors = authOutlinedFieldColors()
            )

            Spacer(modifier = Modifier.height(14.dp))

            AuthFieldLabel(text = stringResource(R.string.auth_new_password_label))
            OutlinedTextField(
                value = newPassword,
                onValueChange = {
                    newPassword = it
                    onClearError()
                },
                placeholder = { Text("6–128 characters", fontFamily = GeistFontFamily) },
                modifier = Modifier
                    .fillMaxWidth()
                    .testTag("forgot_new_password_input"),
                singleLine = true,
                shape = RoundedCornerShape(10.dp),
                visualTransformation = if (newPasswordVisible) VisualTransformation.None else PasswordVisualTransformation(),
                keyboardOptions = KeyboardOptions(
                    keyboardType = KeyboardType.Password,
                    imeAction = ImeAction.Next
                ),
                keyboardActions = KeyboardActions(
                    onNext = { focusManager.moveFocus(FocusDirection.Down) }
                ),
                trailingIcon = {
                    IconButton(onClick = { newPasswordVisible = !newPasswordVisible }) {
                        Icon(
                            imageVector = if (newPasswordVisible) Icons.Default.VisibilityOff else Icons.Default.Visibility,
                            contentDescription = if (newPasswordVisible) "Hide password" else "Show password",
                            tint = MaterialTheme.colorScheme.onSurfaceVariant,
                            modifier = Modifier.size(18.dp)
                        )
                    }
                },
                colors = authOutlinedFieldColors()
            )
            if (newPassword.isNotEmpty() && !isPasswordValid) {
                Text(
                    text = stringResource(R.string.auth_password_length_error),
                    fontFamily = GeistFontFamily,
                    fontSize = 11.5.sp,
                    color = MaterialTheme.colorScheme.error,
                    modifier = Modifier.padding(top = 4.dp)
                )
            }

            Spacer(modifier = Modifier.height(14.dp))

            AuthFieldLabel(text = stringResource(R.string.auth_confirm_password_label))
            OutlinedTextField(
                value = confirmPassword,
                onValueChange = {
                    confirmPassword = it
                    onClearError()
                },
                placeholder = { Text("Re-enter new password", fontFamily = GeistFontFamily) },
                modifier = Modifier
                    .fillMaxWidth()
                    .testTag("forgot_confirm_password_input"),
                singleLine = true,
                shape = RoundedCornerShape(10.dp),
                visualTransformation = if (confirmPasswordVisible) VisualTransformation.None else PasswordVisualTransformation(),
                keyboardOptions = KeyboardOptions(
                    keyboardType = KeyboardType.Password,
                    imeAction = ImeAction.Done
                ),
                keyboardActions = KeyboardActions(
                    onDone = { submitReset() }
                ),
                trailingIcon = {
                    IconButton(onClick = { confirmPasswordVisible = !confirmPasswordVisible }) {
                        Icon(
                            imageVector = if (confirmPasswordVisible) Icons.Default.VisibilityOff else Icons.Default.Visibility,
                            contentDescription = if (confirmPasswordVisible) "Hide confirm password" else "Show confirm password",
                            tint = MaterialTheme.colorScheme.onSurfaceVariant,
                            modifier = Modifier.size(18.dp)
                        )
                    }
                },
                colors = authOutlinedFieldColors()
            )
            if (confirmPassword.isNotEmpty() && !passwordsMatch) {
                Text(
                    text = stringResource(R.string.auth_passwords_do_not_match),
                    fontFamily = GeistFontFamily,
                    fontSize = 11.5.sp,
                    color = MaterialTheme.colorScheme.error,
                    modifier = Modifier.padding(top = 4.dp)
                )
            }

            Spacer(modifier = Modifier.height(18.dp))

            Button(
                onClick = { submitReset() },
                enabled = isResetEnabled,
                shape = RoundedCornerShape(12.dp),
                colors = ButtonDefaults.buttonColors(
                    containerColor = MaterialTheme.colorScheme.primaryContainer,
                    contentColor = MaterialTheme.colorScheme.onPrimaryContainer,
                    disabledContainerColor = MaterialTheme.colorScheme.surfaceContainerHigh,
                    disabledContentColor = MaterialTheme.colorScheme.onSurfaceVariant
                ),
                modifier = Modifier
                    .fillMaxWidth()
                    .height(48.dp)
                    .testTag("forgot_reset_submit_button")
            ) {
                if (loading) {
                    CircularProgressIndicator(
                        modifier = Modifier.size(18.dp),
                        strokeWidth = 2.dp,
                        color = MaterialTheme.colorScheme.onPrimaryContainer
                    )
                    Spacer(modifier = Modifier.width(8.dp))
                    Text(
                        text = stringResource(R.string.auth_resetting_password),
                        fontFamily = GeistFontFamily,
                        fontWeight = FontWeight.SemiBold,
                        fontSize = 14.sp
                    )
                } else {
                    Icon(
                        imageVector = Icons.Default.LockReset,
                        contentDescription = null,
                        modifier = Modifier.size(16.dp)
                    )
                    Spacer(modifier = Modifier.width(8.dp))
                    Text(
                        text = stringResource(R.string.auth_reset_password_button),
                        fontFamily = GeistFontFamily,
                        fontWeight = FontWeight.SemiBold,
                        fontSize = 14.sp
                    )
                }
            }

            Spacer(modifier = Modifier.height(12.dp))
            HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
            Spacer(modifier = Modifier.height(10.dp))

            OutlinedButton(
                onClick = { onToggleStep(false) },
                enabled = !loading,
                shape = RoundedCornerShape(10.dp),
                border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
                modifier = Modifier
                    .fillMaxWidth()
                    .height(48.dp)
                    .testTag("forgot_request_new_code_button")
            ) {
                Text(
                    text = if (cooldownSeconds > 0) {
                        stringResource(R.string.auth_need_new_code_cooldown, cooldownSeconds)
                    } else {
                        stringResource(R.string.auth_need_new_code)
                    },
                    fontFamily = GeistFontFamily,
                    fontSize = 13.sp,
                    fontWeight = FontWeight.Medium,
                    color = MaterialTheme.colorScheme.onSurface
                )
            }
        }

        Spacer(modifier = Modifier.height(8.dp))

        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.Center
        ) {
            TextButton(
                onClick = onBackToSignIn,
                contentPadding = PaddingValues(horizontal = 10.dp, vertical = 4.dp),
                modifier = Modifier
                    .defaultMinSize(minHeight = 48.dp)
                    .testTag("forgot_back_to_signin_button")
            ) {
                Icon(
                    imageVector = Icons.AutoMirrored.Filled.ArrowBack,
                    contentDescription = null,
                    modifier = Modifier.size(16.dp),
                    tint = MaterialTheme.colorScheme.primary
                )
                Spacer(modifier = Modifier.width(6.dp))
                Text(
                    text = stringResource(R.string.auth_back_to_signin),
                    fontFamily = GeistFontFamily,
                    fontSize = 13.sp,
                    fontWeight = FontWeight.SemiBold,
                    color = MaterialTheme.colorScheme.primary
                )
            }
        }
    }
}
