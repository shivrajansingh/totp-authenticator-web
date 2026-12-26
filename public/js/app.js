(function () {
    'use strict';

    const state = {
        user: null,
        accounts: [],
        clockOffset: 0,
        editingId: null,
        verifyingId: null,
        deletingId: null,
        refreshing: false,
        refreshQueued: false,
        lastAutoRefresh: 0,
        toastTimer: null
    };

    function el(id) {
        return document.getElementById(id);
    }

    function setMessage(node, text, kind) {
        if (!node) {
            return;
        }
        node.textContent = text || '';
        node.classList.remove('error', 'success');
        if (kind === 'error' || kind === 'success') {
            node.classList.add(kind);
        }
        node.hidden = !text;
    }

    function showToast(text) {
        const toast = el('toast');
        toast.textContent = text;
        toast.hidden = false;
        if (state.toastTimer) {
            window.clearTimeout(state.toastTimer);
        }
        state.toastTimer = window.setTimeout(function () {
            toast.hidden = true;
            state.toastTimer = null;
        }, 3200);
    }

    function showVaultMessage(text, isError) {
        const banner = el('vault-message');
        banner.textContent = text;
        banner.classList.toggle('banner-error', !!isError);
        banner.hidden = !text;
    }

    function formatCode(code) {
        if (code.length === 6) {
            return code.slice(0, 3) + ' ' + code.slice(3);
        }
        if (code.length === 8) {
            return code.slice(0, 4) + ' ' + code.slice(4);
        }
        return code;
    }

    function metaText(account) {
        const algorithm = account.algorithm === 'SHA1' ? 'SHA-1' : account.algorithm.replace('SHA', 'SHA-');
        return algorithm + ' \u00b7 ' + account.digits + ' digits \u00b7 ' + account.period + 's';
    }

    function findAccount(id) {
        return state.accounts.find(function (account) {
            return account.id === id;
        }) || null;
    }

    function clearDialogs() {
        document.querySelectorAll('dialog[open]').forEach(function (dialog) {
            dialog.close();
        });
    }

    function showAuth() {
        clearDialogs();
        el('app-view').hidden = true;
        el('auth-view').hidden = false;
        el('user-area').hidden = true;
        el('user-chip').textContent = '';
        el('accounts-grid').replaceChildren();
        state.accounts = [];
    }

    function showApp() {
        el('auth-view').hidden = true;
        el('app-view').hidden = false;
        el('user-area').hidden = false;
        el('user-chip').textContent = state.user.name + ' \u00b7 ' + state.user.email;
    }

    function handleSessionExpired() {
        state.user = null;
        showAuth();
        switchTab('login');
        setMessage(el('login-error'), 'Your session has expired. Please sign in again.', 'error');
        showToast('Session expired. Please sign in again.');
    }

    function reportError(error, target) {
        const message = (error && error.message) || 'Something went wrong. Please try again.';
        if (error && error.status === 401) {
            handleSessionExpired();
            return;
        }
        if (target) {
            setMessage(target, message, 'error');
        } else {
            showToast(message);
        }
    }

    function switchTab(tab) {
        const login = tab === 'login';
        el('tab-login').classList.toggle('is-active', login);
        el('tab-register').classList.toggle('is-active', !login);
        el('tab-login').setAttribute('aria-selected', login ? 'true' : 'false');
        el('tab-register').setAttribute('aria-selected', login ? 'false' : 'true');
        el('login-form').hidden = !login;
        el('register-form').hidden = login;
        setMessage(el('login-error'), '', null);
        setMessage(el('register-error'), '', null);
    }

    async function loadAccounts(options) {
        const silent = !!(options && options.silent);
        if (state.refreshing) {
            state.refreshQueued = true;
            return;
        }
        state.refreshing = true;

        try {
            const data = await TotpApi.listAccounts();
            state.clockOffset = data.now - Date.now() / 1000;
            state.accounts = data.accounts.map(function (account) {
                return Object.assign({}, account, { renderedStep: Math.floor(data.now / account.period) });
            });
            renderAccounts();
            if (!silent) {
                showVaultMessage('', false);
            }
        } catch (error) {
            if (error.status === 401) {
                handleSessionExpired();
                return;
            }
            if (!silent) {
                showVaultMessage(error.message, true);
            }
        } finally {
            state.refreshing = false;
            if (state.refreshQueued) {
                state.refreshQueued = false;
                loadAccounts({ silent: true });
            }
        }
    }

    function renderAccounts() {
        const grid = el('accounts-grid');
        const fragment = document.createDocumentFragment();
        state.accounts.forEach(function (account) {
            fragment.appendChild(buildCard(account));
        });
        grid.replaceChildren(fragment);

        const count = state.accounts.length;
        el('vault-summary').textContent = count === 0
            ? 'No accounts yet.'
            : count + (count === 1 ? ' account' : ' accounts') + ' \u00b7 codes refresh automatically';
        el('empty-state').hidden = count > 0;
        el('export-button').disabled = count === 0;

        updateCountdowns();
    }

    function buildCard(account) {
        const card = el('account-template').content.firstElementChild.cloneNode(true);
        card.dataset.id = String(account.id);

        card.querySelector('[data-field="name"]').textContent = account.name;
        const issuerNode = card.querySelector('[data-field="issuer"]');
        if (account.issuer) {
            issuerNode.textContent = account.issuer;
            issuerNode.hidden = false;
        }

        const refs = {
            codeButton: card.querySelector('.code-button'),
            code: card.querySelector('[data-field="code"]'),
            note: card.querySelector('[data-field="note"]'),
            countdown: card.querySelector('[data-field="countdown"]'),
            meta: card.querySelector('[data-field="meta"]'),
            bar: card.querySelector('[data-field="bar"]')
        };

        refs.meta.textContent = metaText(account);

        if (account.code) {
            refs.code.textContent = formatCode(account.code);
            refs.codeButton.setAttribute('aria-label', 'Copy current code for ' + account.name);
            refs.note.hidden = true;
        } else {
            refs.codeButton.classList.add('is-unavailable');
            refs.codeButton.removeAttribute('aria-label');
            refs.codeButton.title = '';
            refs.code.textContent = 'Code unavailable';
            refs.note.textContent = account.error || 'This account cannot be read right now.';
            refs.note.hidden = false;
        }

        card.accountRefs = refs;
        return card;
    }

    function updateCountdowns() {
        const nowSeconds = Date.now() / 1000 + state.clockOffset;
        let needsRefresh = false;

        state.accounts.forEach(function (account) {
            const card = el('accounts-grid').querySelector('.account-card[data-id="' + account.id + '"]');
            if (!card || !card.accountRefs) {
                return;
            }
            const refs = card.accountRefs;
            const step = Math.floor(nowSeconds / account.period);
            const remaining = account.period - (nowSeconds - step * account.period);
            const fraction = Math.max(0, Math.min(1, remaining / account.period));

            if (account.code) {
                refs.bar.style.transform = 'scaleX(' + fraction.toFixed(4) + ')';
                refs.countdown.textContent = 'Refreshes in ' + Math.max(1, Math.ceil(remaining)) + 's';
                card.classList.toggle('is-low', remaining <= 5);
                if (step > account.renderedStep) {
                    account.renderedStep = step;
                    needsRefresh = true;
                }
            } else {
                refs.bar.style.transform = 'scaleX(0)';
                refs.countdown.textContent = 'No active code';
                card.classList.remove('is-low');
            }
        });

        if (needsRefresh) {
            const nowMs = Date.now();
            if (nowMs - state.lastAutoRefresh > 1000) {
                state.lastAutoRefresh = nowMs;
                loadAccounts({ silent: true });
            }
        }
    }

    function openQrDialog(info) {
        const qr = window.qrcode(0, 'M');
        qr.addData(info.otpauthUri);
        qr.make();

        const svg = qr.createSvgTag({ cellSize: 8, margin: 16, scalable: true });
        el('qr-image').src = 'data:image/svg+xml;charset=utf-8,' + encodeURIComponent(svg);
        el('qr-title').textContent = info.issuer ? 'Scan to enroll \u00b7 ' + info.issuer : 'Scan to enroll';
        el('qr-account').textContent = info.issuer ? info.issuer + ' \u2014 ' + info.name : info.name;
        el('qr-secret').textContent = info.secret.match(/.{1,4}/g).join(' ');
        el('qr-uri').textContent = info.otpauthUri;

        const dialog = el('qr-dialog');
        if (!dialog.open) {
            dialog.showModal();
        }
    }

    function openAddDialog() {
        el('add-form').reset();
        setMessage(el('add-error'), '', null);
        setMessage(el('vault-message'), '', null);
        el('add-dialog').showModal();
        el('add-name').focus();
    }

    function openVerifyDialog(account) {
        state.verifyingId = account.id;
        el('verify-form').reset();
        el('verify-description').textContent = 'Enter the current ' + account.digits + '-digit code for "'
            + account.name + '" to confirm your enrollment. Each code is accepted only once.';
        setMessage(el('verify-result'), '', null);
        el('verify-dialog').showModal();
        el('verify-code').focus();
    }

    function openEditDialog(account) {
        state.editingId = account.id;
        el('edit-form').reset();
        el('edit-name').value = account.name;
        el('edit-issuer').value = account.issuer || '';
        setMessage(el('edit-error'), '', null);
        el('edit-dialog').showModal();
        el('edit-name').focus();
    }

    function openDeleteDialog(account) {
        state.deletingId = account.id;
        el('confirm-text').textContent = '"' + account.name + '" and its secret will be permanently removed from your vault. This cannot be undone.';
        el('confirm-dialog').showModal();
    }

    async function withBusy(button, task) {
        if (button) {
            button.disabled = true;
        }
        try {
            await task();
        } finally {
            if (button) {
                button.disabled = false;
            }
        }
    }

    function bindEvents() {
        el('tab-login').addEventListener('click', function () {
            switchTab('login');
        });
        el('tab-register').addEventListener('click', function () {
            switchTab('register');
        });

        document.querySelectorAll('[data-close-dialog]').forEach(function (button) {
            button.addEventListener('click', function () {
                const dialog = button.closest('dialog');
                if (dialog) {
                    dialog.close();
                }
            });
        });

        el('qr-dialog').addEventListener('close', function () {
            el('qr-image').removeAttribute('src');
        });

        el('login-form').addEventListener('submit', async function (event) {
            event.preventDefault();
            const button = event.submitter || el('login-form').querySelector('button[type="submit"]');
            setMessage(el('login-error'), '', null);
            const email = el('login-email').value.trim();
            const password = el('login-password').value;
            if (!email || !password) {
                setMessage(el('login-error'), 'Enter your email and password.', 'error');
                return;
            }
            await withBusy(button, async function () {
                try {
                    const data = await TotpApi.login(email, password);
                    state.user = data.user;
                    el('login-form').reset();
                    showApp();
                    await loadAccounts({ silent: false });
                } catch (error) {
                    setMessage(el('login-error'), error.message, 'error');
                }
            });
        });

        el('register-form').addEventListener('submit', async function (event) {
            event.preventDefault();
            const button = event.submitter || el('register-form').querySelector('button[type="submit"]');
            setMessage(el('register-error'), '', null);
            const name = el('register-name').value.trim();
            const email = el('register-email').value.trim();
            const password = el('register-password').value;
            if (!name || !email || !password) {
                setMessage(el('register-error'), 'Fill in your name, email and a password.', 'error');
                return;
            }
            await withBusy(button, async function () {
                try {
                    const data = await TotpApi.register(name, email, password);
                    state.user = data.user;
                    el('register-form').reset();
                    showApp();
                    await loadAccounts({ silent: false });
                    showToast('Account created. Add your first TOTP account.');
                } catch (error) {
                    setMessage(el('register-error'), error.message, 'error');
                }
            });
        });

        el('logout-button').addEventListener('click', async function () {
            const button = el('logout-button');
            await withBusy(button, async function () {
                try {
                    await TotpApi.logout();
                } catch (error) {
                    if (error.status !== 401) {
                        showToast(error.message);
                        return;
                    }
                }
                state.user = null;
                showAuth();
                switchTab('login');
                el('login-form').reset();
                showToast('Signed out.');
            });
        });

        el('add-button').addEventListener('click', openAddDialog);
        el('empty-add-button').addEventListener('click', openAddDialog);

        el('add-form').addEventListener('submit', async function (event) {
            event.preventDefault();
            const button = event.submitter || el('add-form').querySelector('button[type="submit"]');
            setMessage(el('add-error'), '', null);
            const payload = {
                name: el('add-name').value.trim(),
                issuer: el('add-issuer').value.trim(),
                secret: el('add-secret').value.trim(),
                digits: Number(el('add-digits').value),
                period: Number(el('add-period').value),
                algorithm: el('add-algorithm').value
            };
            if (!payload.name) {
                setMessage(el('add-error'), 'Account name is required.', 'error');
                el('add-name').focus();
                return;
            }
            await withBusy(button, async function () {
                try {
                    const data = await TotpApi.addAccount(payload);
                    el('add-dialog').close();
                    el('add-form').reset();
                    await loadAccounts({ silent: true });
                    openQrDialog({
                        name: data.account.name,
                        issuer: data.account.issuer,
                        secret: data.secret,
                        otpauthUri: data.otpauthUri
                    });
                    showToast(data.generated ? 'Account added with a newly generated secret.' : 'Account added.');
                } catch (error) {
                    reportError(error, el('add-error'));
                    if (error.status === 401) {
                        el('add-dialog').close();
                    }
                }
            });
        });

        el('accounts-grid').addEventListener('click', async function (event) {
            const button = event.target.closest('[data-action]');
            const card = event.target.closest('.account-card');
            if (!button || !card) {
                return;
            }
            const account = findAccount(Number(card.dataset.id));
            if (!account) {
                return;
            }
            const action = button.dataset.action;

            if (action === 'copy') {
                if (!account.code) {
                    return;
                }
                try {
                    await navigator.clipboard.writeText(account.code);
                    showToast('Code copied to clipboard.');
                } catch (copyError) {
                    showToast('Copy failed. Select the code and copy it manually.');
                }
                return;
            }

            if (action === 'qr') {
                try {
                    const data = await TotpApi.getOtpauth(account.id);
                    openQrDialog({
                        name: data.account.name,
                        issuer: data.account.issuer,
                        secret: data.secret,
                        otpauthUri: data.otpauthUri
                    });
                } catch (error) {
                    reportError(error, null);
                }
                return;
            }

            if (action === 'verify') {
                openVerifyDialog(account);
                return;
            }

            if (action === 'edit') {
                openEditDialog(account);
                return;
            }

            if (action === 'delete') {
                openDeleteDialog(account);
            }
        });

        el('verify-form').addEventListener('submit', async function (event) {
            event.preventDefault();
            const button = event.submitter || el('verify-form').querySelector('button[type="submit"]');
            const code = el('verify-code').value.trim();
            if (!code) {
                setMessage(el('verify-result'), 'Enter the code shown in your authenticator app.', 'error');
                return;
            }
            await withBusy(button, async function () {
                try {
                    const data = await TotpApi.verifyCode(state.verifyingId, code);
                    if (data.valid) {
                        setMessage(el('verify-result'), data.message, 'success');
                        el('verify-code').value = '';
                        el('verify-code').focus();
                    } else {
                        let message = data.message;
                        if (typeof data.remainingAttempts === 'number') {
                            message += ' Attempts left: ' + data.remainingAttempts + '.';
                        }
                        setMessage(el('verify-result'), message, 'error');
                    }
                } catch (error) {
                    if (error.status === 401) {
                        el('verify-dialog').close();
                        handleSessionExpired();
                        return;
                    }
                    setMessage(el('verify-result'), error.message, 'error');
                }
            });
        });

        el('edit-form').addEventListener('submit', async function (event) {
            event.preventDefault();
            const button = event.submitter || el('edit-form').querySelector('button[type="submit"]');
            setMessage(el('edit-error'), '', null);
            const name = el('edit-name').value.trim();
            if (!name) {
                setMessage(el('edit-error'), 'Account name is required.', 'error');
                return;
            }
            await withBusy(button, async function () {
                try {
                    await TotpApi.updateAccount(state.editingId, {
                        name: name,
                        issuer: el('edit-issuer').value.trim()
                    });
                    el('edit-dialog').close();
                    await loadAccounts({ silent: true });
                    showToast('Account updated.');
                } catch (error) {
                    reportError(error, el('edit-error'));
                    if (error.status === 401) {
                        el('edit-dialog').close();
                    }
                }
            });
        });

        el('confirm-delete-button').addEventListener('click', async function () {
            const button = el('confirm-delete-button');
            await withBusy(button, async function () {
                try {
                    await TotpApi.deleteAccount(state.deletingId);
                    el('confirm-dialog').close();
                    await loadAccounts({ silent: true });
                    showToast('Account deleted.');
                } catch (error) {
                    el('confirm-dialog').close();
                    if (error.status === 404) {
                        await loadAccounts({ silent: true });
                        showToast('That account no longer exists.');
                        return;
                    }
                    reportError(error, null);
                }
            });
        });

        el('export-button').addEventListener('click', async function () {
            const button = el('export-button');
            await withBusy(button, async function () {
                try {
                    const data = await TotpApi.exportAccounts();
                    const blob = new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' });
                    const url = URL.createObjectURL(blob);
                    const link = document.createElement('a');
                    link.href = url;
                    link.download = 'totp-authenticator-export.json';
                    document.body.appendChild(link);
                    link.click();
                    link.remove();
                    window.setTimeout(function () {
                        URL.revokeObjectURL(url);
                    }, 1000);
                    const count = Array.isArray(data.accounts) ? data.accounts.length : 0;
                    showToast('Exported ' + count + (count === 1 ? ' account' : ' accounts') + '. Keep the file private.');
                } catch (error) {
                    reportError(error, null);
                }
            });
        });

        document.addEventListener('visibilitychange', function () {
            if (document.visibilityState === 'visible' && state.user && !state.refreshing) {
                loadAccounts({ silent: true });
            }
        });
    }

    async function init() {
        bindEvents();
        window.setInterval(updateCountdowns, 250);

        try {
            const session = await TotpApi.session();
            if (session.authenticated && session.user) {
                state.user = session.user;
                showApp();
                await loadAccounts({ silent: true });
            } else {
                showAuth();
                switchTab('login');
            }
        } catch (error) {
            showAuth();
            switchTab('login');
            setMessage(el('login-error'), error.message, 'error');
        }
    }

    document.addEventListener('DOMContentLoaded', init);
})();
