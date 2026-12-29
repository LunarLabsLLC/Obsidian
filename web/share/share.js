const screen = document.querySelector('#screen')
const feedback = document.querySelector('#feedback')
const page = new AbortController()
const viewRetryWindow = 15 * 60 * 1000
const bufferedDownloadLimit = 64 * 1024 * 1024

const ending = {
  expired: ['This link has expired', 'Ask the person who sent it for a new link.'],
  revoked: ['This link was revoked', 'The person who made it turned it off. Ask them for a new link if you still need what it held.'],
  'used-up': ['All views used', 'The link has been opened as many times as its sender allowed. If you didn’t open it yourself, tell the sender.'],
  incomplete: ['This link is incomplete', 'Copy the whole link from the message again, including everything after the #. An incomplete link does not count as a view.'],
  missing: ['Nothing at this link', 'It may have been mistyped or removed after it ended. Ask the sender to check the link.'],
  unavailable: ['Couldn’t reach the share service', 'Check your connection and try again.'],
  limited: ['Too many requests', 'Wait before trying again.'],
  unsupported: ['This browser cannot open the link', 'Try updating your browser or opening the link in another one.'],
  unreadable: ['Couldn’t open the shared secret', 'Ask the sender to check the link or send a new one. A view may already have been used.'],
}

const confirmedEnd = new Map([
  ['link-expired', 'expired'],
  ['link-revoked', 'revoked'],
  ['link-used-up', 'used-up'],
])

function element(tag, text, className) {
  const node = document.createElement(tag)
  if (text !== undefined) node.textContent = text
  if (className) node.className = className
  return node
}

function button(text, action, className = 'plain') {
  const control = element('button', text, className)
  control.type = 'button'
  if (action) control.addEventListener('click', action)
  return control
}

function show(title, ...content) {
  if (page.signal.aborted) return
  const heading = element('h1', title)
  heading.tabIndex = -1
  feedback.textContent = ''
  screen.replaceChildren(heading, ...content)
  heading.focus()
}

function end(state, retry, retryAfter) {
  const [title, detail] = ending[state]
  const message = retryAfter ? `Try again in ${retryAfter} seconds.` : detail
  const action = retry && button('Try again', retry, 'key')
  if (action && retryAfter) {
    action.disabled = true
    setTimeout(() => { action.disabled = false }, retryAfter * 1000)
  }
  show(title, element('p', message), ...(action ? [action] : []))
}

function conditions(status) {
  const result = element('div', undefined, 'conditions')
  const { expires, remaining } = status
  if (remaining !== null) result.append(element('strong', remaining === 1 ? '1 view left' : `${remaining} views left`))
  const date = new Date(expires * 1000)
  if (Number.isFinite(date.getTime())) {
    const time = element('time', new Intl.DateTimeFormat(undefined, {
      dateStyle: 'medium', timeStyle: 'short',
    }).format(date))
    time.dateTime = date.toISOString()
    const expiry = element('p', 'Until ')
    expiry.append(time)
    result.append(expiry)
  }
  return result
}

async function fetchBytes(path, headers, body) {
  const controller = new AbortController()
  const abort = () => controller.abort()
  page.signal.addEventListener('abort', abort, { once: true })
  const timeout = setTimeout(abort, 30000)
  try {
    const response = await fetch(path, {
      method: body ? 'POST' : 'GET',
      headers,
      body,
      cache: 'no-store',
      credentials: 'omit',
      redirect: 'error',
      referrerPolicy: 'no-referrer',
      signal: controller.signal,
    })
    const type = response.headers.get('content-type')?.split(';')[0]
    if (type !== 'application/cbor') throw { state: 'unavailable' }
    return { response, bytes: new Uint8Array(await response.arrayBuffer()) }
  } finally {
    clearTimeout(timeout)
    page.signal.removeEventListener('abort', abort)
  }
}

function copyButton(value, label) {
  const control = button('Copy', async () => {
    try {
      await navigator.clipboard.writeText(value)
      feedback.textContent = `${label} copied.`
    } catch {
      feedback.textContent = 'Couldn’t copy automatically.'
    }
  })
  control.setAttribute('aria-label', `Copy ${label}`)
  return control
}

function fieldRow(list, { name, value, concealed }, secret) {
  const row = element('div', undefined, 'field')
  const label = name || 'Value'
  row.append(element('dt', label))
  const detail = element('dd')
  const display = element('p', concealed ? '••••••••' : value, secret ? 'value secret' : 'value')
  const actions = element('div', undefined, 'actions')
  if (concealed) {
    let revealed = false
    const reveal = button('Show', () => {
      revealed = !revealed
      reveal.textContent = revealed ? 'Hide' : 'Show'
      reveal.setAttribute('aria-label', `${reveal.textContent} ${label}`)
      display.textContent = revealed ? value : '••••••••'
      display.classList.toggle('secret', revealed)
    })
    reveal.setAttribute('aria-label', `Show ${label}`)
    actions.append(reveal)
  }
  actions.append(copyButton(value, label))
  detail.append(display, actions)
  row.append(detail)
  list.append(row)
}

function showCopy(copy, status, download) {
  const content = JSON.parse(copy.describe())
  document.fonts.load('1rem "JetBrains Mono"').catch(() => {})
  document.body.classList.add('shared')
  const values = element('dl', undefined, 'values')
  if (content.kind === 'text') fieldRow(values, { name: 'Text', value: content.text }, true)
  for (const field of content.fields ?? []) {
    if (field.value !== null) fieldRow(values, field)
  }
  for (const file of content.files ?? []) {
    const row = element('div', undefined, 'field')
    const action = button('Download', () => download(copy, file, action))
    action.setAttribute('aria-label', `Download ${file.name}`)
    const detail = element('dd')
    detail.append(action)
    row.append(element('dt', file.name), detail)
    values.append(row)
  }
  const warning = status.remaining === 1
    ? 'This was the last view available when you checked the link. Copy or download what you need before closing or reloading this page.'
    : 'Copy or download what you need before closing or reloading this page.'
  show(content.title || 'Shared secret', element('p', warning, 'banner'), values)
}

async function start() {
  if (!/^\/s\/[A-Za-z0-9_-]{22}$/.test(location.pathname) || !location.hash) {
    end('incomplete')
    return
  }

  let wasm
  let link
  if (!globalThis.crypto?.getRandomValues) {
    end('unsupported')
    return
  }
  try {
    wasm = await import('./obsidian-share.js')
    await wasm.default()
  } catch {
    end('unsupported')
    return
  }
  try {
    link = wasm.ShareLink.parse(location.pathname + location.hash)
  } catch {
    end('incomplete')
    return
  }
  if (page.signal.aborted) {
    link.free()
    return
  }
  const route = `/v1/links/${link.apiId()}`
  const authorization = `Bearer ${link.statusToken()}`
  const view = globalThis.crypto.getRandomValues(new Uint8Array(32))
  const viewHeader = btoa(String.fromCharCode(...view)).replaceAll('+', '-').replaceAll('/', '_').replace(/=+$/, '')
  let sharedCopy
  let retryDeadline

  page.signal.addEventListener('abort', () => {
    sharedCopy?.free()
    link.free()
    view.fill(0)
  }, { once: true })

  async function request(suffix = '', body, file = false) {
    const headers = { authorization }
    if (body) headers['content-type'] = 'application/cbor'
    if (file) headers['obsidian-view'] = viewHeader
    const { response, bytes } = await fetchBytes(route + suffix, headers, body)
    if (page.signal.aborted) throw { state: 'unavailable' }
    if (response.ok) return bytes
    let error
    try {
      error = JSON.parse(wasm.readShareError(bytes))
    } catch {
      throw { state: 'unavailable' }
    }
    const { code, retryAfter } = error
    if (response.status === 410 && confirmedEnd.has(code)) throw { state: confirmedEnd.get(code) }
    if (response.status === 404 && code === 'not-found') throw { state: 'missing' }
    if (response.status === 403 && code === 'wrong-passcode') throw { state: 'wrong-passcode' }
    if (response.status === 429) throw { state: 'limited', retryAfter }
    throw { state: 'unavailable' }
  }

  async function download(copy, file, action) {
    action.disabled = true
    action.textContent = 'Downloading…'
    feedback.textContent = ''
    const name = file.name.replace(/[\\/\u0000-\u001f\u007f]/g, '_') || 'attachment'
    const parts = []
    let writer
    let size = 0
    try {
      if (file.size > bufferedDownloadLimit) {
        if (!window.showSaveFilePicker) {
          feedback.textContent = 'This browser cannot download this large file. Open the link in a browser that can save files directly.'
          return
        }
        const target = await window.showSaveFilePicker({ suggestedName: name })
        writer = await target.createWritable()
      }
      for (let index = 0; index < file.parts; index += 1) {
        const sealed = await request(`/files/${file.id}/parts/${index}`, undefined, true)
        const part = copy.openPart(file.id, index, sealed)
        size += part.byteLength
        if (writer) {
          try {
            await writer.write(part)
          } finally {
            part.fill(0)
          }
        } else {
          parts.push(part)
        }
      }
      if (page.signal.aborted || size !== file.size) throw { state: 'unreadable' }
      if (writer) {
        await writer.close()
      } else {
        const blob = new Blob(parts, { type: 'application/octet-stream' })
        const url = URL.createObjectURL(blob)
        const save = element('a')
        save.href = url
        save.download = name
        save.click()
        setTimeout(() => URL.revokeObjectURL(url), 30000)
      }
      feedback.textContent = writer ? 'File saved.' : 'Download started.'
    } catch (error) {
      await writer?.abort().catch(() => {})
      if (error.name !== 'AbortError') {
        feedback.textContent = ending[error.state]?.[0] || 'Couldn’t download the file.'
      }
    } finally {
      for (const part of parts) part.fill(0)
      action.disabled = false
      action.textContent = 'Download'
    }
  }

  function ready(status, error) {
    const form = element('form')
    const title = status.passcode ? 'Enter the passcode' : 'A secret was shared with you'
    const detail = status.passcode
      ? 'The sender set a passcode. They should have given it to you separately from the link.'
      : 'Open it here with Obsidian, a password manager. You don’t need an account.'
    const action = button('Show the secret', null, 'key')
    action.type = 'submit'
    let input
    if (status.passcode) {
      const label = element('label', 'Passcode')
      input = element('input')
      input.type = 'password'
      input.required = true
      input.autocomplete = 'off'
      input.spellcheck = false
      input.autocapitalize = 'none'
      input.setAttribute('aria-describedby', 'passcode-feedback')
      label.append(input)
      form.append(label)
      const message = element('p', error, 'error')
      message.id = 'passcode-feedback'
      if (error) input.setAttribute('aria-invalid', 'true')
      form.append(message)
    }
    form.append(action)
    form.addEventListener('submit', event => {
      event.preventDefault()
      if (action.disabled) return
      action.disabled = true
      const passcode = input?.value
      if (input) input.value = ''
      open(status, passcode)
    })
    const notice = status.remaining === 1
      ? 'This is the last time this link opens. Be ready to copy or download what it shows.'
      : 'Showing the secret uses one view.'
    show(title, element('p', detail), conditions(status), element('p', notice, 'banner'), form,
      element('small', 'Obsidian decrypts the secret in your browser. The key after # stays in your browser.'))
    if (error) input.focus()
  }

  async function open(status, passcode) {
    if (retryDeadline && Date.now() >= retryDeadline) {
      show('The retry window ended', element('p', 'A view may already have been used. Reload the link to check whether it can open again.'))
      return
    }
    show('Opening the secret…')
    const retry = () => status.passcode ? ready(status) : open(status)
    let key
    let body
    try {
      key = link.unlock(passcode)
      passcode = undefined
      body = key.viewRequest(view)
    } catch {
      key?.free()
      if (status.passcode) ready(status, 'That passcode couldn’t be processed. Check it with the sender.')
      else end('unsupported')
      return
    }
    const started = Date.now()
    let bytes
    try {
      bytes = await request('/views', body)
    } catch (error) {
      if (error.state === 'wrong-passcode' && status.passcode) {
        ready(status, 'That passcode did not open this link. Capital letters and hyphens count.')
      } else if (error.state === 'unavailable' || !error.state) {
        retryDeadline ??= started + viewRetryWindow
        show('Couldn’t confirm the open', element('p', 'A view may already have been used. Retry here to continue the same attempt.'),
          button('Try again', retry, 'key'))
      } else {
        end(ending[error.state] ? error.state : 'unavailable',
          error.state === 'limited' ? retry : undefined, error.retryAfter)
      }
      return
    } finally {
      body.fill(0)
      if (!bytes) key.free()
    }
    try {
      sharedCopy = key.openResponse(bytes)
      showCopy(sharedCopy, status, download)
    } catch (error) {
      end(error.message === 'unsupported' ? 'unsupported' : 'unreadable')
    } finally {
      key.free()
    }
  }

  async function check() {
    show('Checking the link…')
    let status
    try {
      status = JSON.parse(wasm.readShareStatus(await request()))
    } catch (error) {
      const state = error.state || (error.message === 'unsupported' ? 'unsupported' : 'unavailable')
      end(state, state === 'limited' || state === 'unavailable' ? check : undefined, error.retryAfter)
      return
    }
    if (status.ended) end(status.ended)
    else ready(status)
  }

  await check()
}

window.addEventListener('pagehide', () => {
  page.abort()
  screen.replaceChildren()
  feedback.textContent = ''
})
window.addEventListener('pageshow', event => {
  if (event.persisted) location.reload()
})
window.addEventListener('hashchange', () => location.reload())
start()
