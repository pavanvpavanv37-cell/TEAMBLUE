# Kavacha Threat Shield

Kavacha Threat Shield is a Chrome extension that monitors browsing activity, scans downloads, and warns about suspicious or dangerous links in real time.

It is designed to help users:

- detect risky websites during browsing
- flag suspicious and dangerous downloads
- review recent activity and scan history
- export a visual activity report

## Features

- Real-time URL risk scoring
- Dangerous website warning overlay
- Safe, suspicious, and dangerous notifications
- Download scanning for APKs and other risky file types
- Auto-block option for dangerous downloads
- Recent activity tracking
- Settings page with activity-based scan reports
- Exportable HTML report with charts and detailed tables

## What Kavacha Checks

Kavacha currently evaluates:

- file extensions such as `.apk`, `.exe`, `.jar`, `.zip`
- risky URL patterns
- suspicious keywords
- insecure HTTP downloads
- known threat domains
- sideloaded APK sources
- known risky training APK names such as DIVA

Optional VirusTotal support is available through an API key in Settings.

## Important Note

Kavacha is a browser-extension security assistant, not a full antivirus or OS firewall.

It can:

- analyze URLs and download metadata
- warn the user
- block dangerous downloads inside the browser flow

It does not yet:

- fully reverse engineer APK contents during download
- replace antivirus software
- replace a system firewall

## Installation

1. Download or clone this repository.
2. Open Chrome and go to `chrome://extensions/`.
3. Enable `Developer mode`.
4. Click `Load unpacked`.
5. Select this project folder.

## Usage

### Popup

The popup shows:

- protection status
- manual URL scan
- visit counters
- recent activity
- activity details

### Settings

The settings page lets you:

- enable or disable protection
- add a VirusTotal API key
- enable browser notifications
- enable auto-block for dangerous downloads
- review scan reports based on recent activity
- export a visual HTML report

## Export Report

The Settings page export button generates an `.html` report that includes:

- summary cards
- pie chart
- bar chart
- assessment section
- detailed activity table

This file can be opened directly in a browser and shared as a readable report.

## Permissions Used

Kavacha uses the following Chrome permissions:

- `storage`
- `contextMenus`
- `notifications`
- `downloads`
- `tabs`
- `webNavigation`

It also uses host access for:

- `<all_urls>`

This is required to monitor navigations and downloads across sites.

## Current Behavior

- Safe APKs can still notify you after scanning.
- Dangerous websites show both a warning screen and a short-lived report notification.
- Dangerous downloads can be auto-blocked when enabled.
- Known vulnerable training APK names like DIVA are treated as dangerous in the download flow.

## Project Structure

- [manifest.json](./manifest.json)
- [background.js](./background.js)
- [content.js](./content.js)
- [scanner.js](./scanner.js)
- [popup.html](./popup.html)
- [popup.js](./popup.js)
- [popup.css](./popup.css)
- [settings.html](./settings.html)
- [settings.js](./settings.js)

## Roadmap Ideas

- APK hash reputation lookup
- deeper APK static analysis
- allowlist and blocklist support
- better test coverage
- improved incident reporting workflow

## License

Add your preferred license here before publishing.
