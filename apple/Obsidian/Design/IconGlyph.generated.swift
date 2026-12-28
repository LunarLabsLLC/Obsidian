import SwiftUI

enum IconGlyph: String {
    case chevronLeft = "chevron.left"
    case chevronRight = "chevron.right"
    case chevronDown = "chevron.down"
    case actionReveal = "action.reveal"
    case actionConceal = "action.conceal"
    case actionCopy = "action.copy"
    case actionAdd = "action.add"
    case actionLock = "action.lock"
    case actionClose = "action.close"
    case actionSettings = "action.settings"
    case actionEdit = "action.edit"
    case actionSearch = "action.search"
    case actionSort = "action.sort"
    case actionFilter = "action.filter"
    case actionOpen = "action.open"
    case actionConfirm = "action.confirm"
    case actionRestore = "action.restore"
    case actionGenerate = "action.generate"
    case actionRegenerate = "action.regenerate"
    case themeSystem = "theme.system"
    case themeLight = "theme.light"
    case themeDark = "theme.dark"
    case keyEnter = "key.enter"
    case stateBiometric = "state.biometric"
    case stateSynced = "state.synced"
    case navAllItems = "nav.all-items"
    case navBackup = "nav.backup"
    case navVault = "nav.vault"
    case vaultHome = "vault.home"
    case vaultWork = "vault.work"
    case vaultFamily = "vault.family"
    case vaultServers = "vault.servers"
    case vaultTravel = "vault.travel"
    case statusInfo = "status.info"
    case statusWarning = "status.warning"
    case statusDanger = "status.danger"
    case fieldEmail = "field.email"
    case fieldPassword = "field.password"
    case fieldUsername = "field.username"
    case itemApiCredential = "item.api-credential"
    case itemCard = "item.card"
    case itemCertificate = "item.certificate"
    case itemCryptoPhrase = "item.crypto-phrase"
    case itemCustom = "item.custom"
    case itemDatabase = "item.database"
    case itemDocument = "item.document"
    case itemEnv = "item.env"
    case itemIdentity = "item.identity"
    case itemLicence = "item.licence"
    case itemNote = "item.note"
    case itemPasskey = "item.passkey"
    case itemRecoveryCodes = "item.recovery-codes"
    case itemServer = "item.server"
    case itemSshKey = "item.ssh-key"
    case itemWifi = "item.wifi"

    static let grid: CGFloat = 24

    var outline: Path {
        switch self {
        case .chevronLeft:
            return Path { outline in
                outline.addPath(Self.stroke(width: 1.75) { path in
                    path.move(to: CGPoint(x: 15, y: 18))
                    path.addLine(to: CGPoint(x: 9, y: 12))
                    path.addLine(to: CGPoint(x: 15, y: 6))
                })
            }
        case .chevronRight:
            return Path { outline in
                outline.addPath(Self.stroke(width: 1.75) { path in
                    path.move(to: CGPoint(x: 9, y: 18))
                    path.addLine(to: CGPoint(x: 15, y: 12))
                    path.addLine(to: CGPoint(x: 9, y: 6))
                })
            }
        case .chevronDown:
            return Path { outline in
                outline.addPath(Self.stroke(width: 1.75) { path in
                    path.move(to: CGPoint(x: 6, y: 9))
                    path.addLine(to: CGPoint(x: 12, y: 15))
                    path.addLine(to: CGPoint(x: 18, y: 9))
                })
            }
        case .actionReveal:
            return Path { outline in
                outline.addPath(Self.stroke(width: 1.75) { path in
                    path.move(to: CGPoint(x: 2.062, y: 12.348))
                    path.addCurve(to: CGPoint(x: 2.062, y: 11.652), control1: CGPoint(x: 1.97866, y: 12.1235), control2: CGPoint(x: 1.97866, y: 11.8765))
                    path.addCurve(to: CGPoint(x: 12, y: 5.00062), control1: CGPoint(x: 3.72202, y: 7.62691), control2: CGPoint(x: 7.64603, y: 5.00062))
                    path.addCurve(to: CGPoint(x: 21.938, y: 11.652), control1: CGPoint(x: 16.354, y: 5.00062), control2: CGPoint(x: 20.278, y: 7.62691))
                    path.addCurve(to: CGPoint(x: 21.938, y: 12.348), control1: CGPoint(x: 22.0213, y: 11.8765), control2: CGPoint(x: 22.0213, y: 12.1235))
                    path.addCurve(to: CGPoint(x: 12, y: 18.9994), control1: CGPoint(x: 20.278, y: 16.3731), control2: CGPoint(x: 16.354, y: 18.9994))
                    path.addCurve(to: CGPoint(x: 2.062, y: 12.348), control1: CGPoint(x: 7.64603, y: 18.9994), control2: CGPoint(x: 3.72202, y: 16.3731))
                    path.addEllipse(in: CGRect(x: 9, y: 9, width: 6, height: 6))
                })
            }
        case .actionConceal:
            return Path { outline in
                outline.addPath(Self.stroke(width: 1.75) { path in
                    path.move(to: CGPoint(x: 10.733, y: 5.076))
                    path.addCurve(to: CGPoint(x: 21.938, y: 11.651), control1: CGPoint(x: 15.5201, y: 4.50551), control2: CGPoint(x: 20.1012, y: 7.19362))
                    path.addCurve(to: CGPoint(x: 21.938, y: 12.347), control1: CGPoint(x: 22.0213, y: 11.8755), control2: CGPoint(x: 22.0213, y: 12.1225))
                    path.addCurve(to: CGPoint(x: 20.494, y: 14.837), control1: CGPoint(x: 21.5705, y: 13.238), control2: CGPoint(x: 21.0848, y: 14.0755))
                    path.move(to: CGPoint(x: 14.084, y: 14.158))
                    path.addCurve(to: CGPoint(x: 9.87854, y: 14.1215), control1: CGPoint(x: 12.9069, y: 15.2949), control2: CGPoint(x: 11.0357, y: 15.2787))
                    path.addCurve(to: CGPoint(x: 9.842, y: 9.916), control1: CGPoint(x: 8.72134, y: 12.9643), control2: CGPoint(x: 8.70508, y: 11.0931))
                    path.move(to: CGPoint(x: 17.479, y: 17.499))
                    path.addCurve(to: CGPoint(x: 8.59363, y: 18.4459), control1: CGPoint(x: 14.7949, y: 19.0889), control2: CGPoint(x: 11.5525, y: 19.4345))
                    path.addCurve(to: CGPoint(x: 2.062, y: 12.348), control1: CGPoint(x: 5.63475, y: 17.4573), control2: CGPoint(x: 3.25127, y: 15.2321))
                    path.addCurve(to: CGPoint(x: 2.062, y: 11.652), control1: CGPoint(x: 1.97866, y: 12.1235), control2: CGPoint(x: 1.97866, y: 11.8765))
                    path.addCurve(to: CGPoint(x: 6.508, y: 6.509), control1: CGPoint(x: 2.94863, y: 9.50186), control2: CGPoint(x: 4.50867, y: 7.69725))
                    path.move(to: CGPoint(x: 2, y: 2))
                    path.addLine(to: CGPoint(x: 22, y: 22))
                })
            }
        case .actionCopy:
            return Path { outline in
                outline.addPath(Self.stroke(width: 1.75) { path in
                    path.addRoundedRect(in: CGRect(x: 8, y: 8, width: 14, height: 14), cornerSize: CGSize(width: 2, height: 2), style: .circular)
                    path.move(to: CGPoint(x: 4, y: 16))
                    path.addCurve(to: CGPoint(x: 2, y: 14), control1: CGPoint(x: 2.9, y: 16), control2: CGPoint(x: 2, y: 15.1))
                    path.addLine(to: CGPoint(x: 2, y: 4))
                    path.addCurve(to: CGPoint(x: 4, y: 2), control1: CGPoint(x: 2, y: 2.9), control2: CGPoint(x: 2.9, y: 2))
                    path.addLine(to: CGPoint(x: 14, y: 2))
                    path.addCurve(to: CGPoint(x: 16, y: 4), control1: CGPoint(x: 15.1, y: 2), control2: CGPoint(x: 16, y: 2.9))
                })
            }
        case .actionAdd:
            return Path { outline in
                outline.addPath(Self.stroke(width: 1.75) { path in
                    path.move(to: CGPoint(x: 5, y: 12))
                    path.addLine(to: CGPoint(x: 19, y: 12))
                    path.move(to: CGPoint(x: 12, y: 5))
                    path.addLine(to: CGPoint(x: 12, y: 19))
                })
            }
        case .actionLock:
            return Path { outline in
                outline.addPath(Self.stroke(width: 1.75) { path in
                    path.addRoundedRect(in: CGRect(x: 3, y: 11, width: 18, height: 11), cornerSize: CGSize(width: 2, height: 2), style: .circular)
                    path.move(to: CGPoint(x: 7, y: 11))
                    path.addLine(to: CGPoint(x: 7, y: 7))
                    path.addCurve(to: CGPoint(x: 12, y: 2), control1: CGPoint(x: 7, y: 4.23858), control2: CGPoint(x: 9.23858, y: 2))
                    path.addCurve(to: CGPoint(x: 17, y: 7), control1: CGPoint(x: 14.7614, y: 2), control2: CGPoint(x: 17, y: 4.23858))
                    path.addLine(to: CGPoint(x: 17, y: 11))
                })
            }
        case .actionClose:
            return Path { outline in
                outline.addPath(Self.stroke(width: 1.75) { path in
                    path.move(to: CGPoint(x: 18, y: 6))
                    path.addLine(to: CGPoint(x: 6, y: 18))
                    path.move(to: CGPoint(x: 6, y: 6))
                    path.addLine(to: CGPoint(x: 18, y: 18))
                })
            }
        case .actionSettings:
            return Path { outline in
                outline.addPath(Self.stroke(width: 1.75) { path in
                    path.move(to: CGPoint(x: 9.671, y: 4.136))
                    path.addCurve(to: CGPoint(x: 12.0005, y: 2.01743), control1: CGPoint(x: 9.78517, y: 2.93484), control2: CGPoint(x: 10.7939, y: 2.01743))
                    path.addCurve(to: CGPoint(x: 14.33, y: 4.136), control1: CGPoint(x: 13.2071, y: 2.01743), control2: CGPoint(x: 14.2158, y: 2.93484))
                    path.addCurve(to: CGPoint(x: 15.4915, y: 5.95668), control1: CGPoint(x: 14.3972, y: 4.89594), control2: CGPoint(x: 14.8307, y: 5.57541))
                    path.addCurve(to: CGPoint(x: 17.649, y: 6.051), control1: CGPoint(x: 16.1523, y: 6.33795), control2: CGPoint(x: 16.9574, y: 6.37315))
                    path.addCurve(to: CGPoint(x: 20.6425, y: 7.0111), control1: CGPoint(x: 18.7452, y: 5.55329), control2: CGPoint(x: 20.0402, y: 5.96863))
                    path.addCurve(to: CGPoint(x: 19.979, y: 10.084), control1: CGPoint(x: 21.2448, y: 8.05357), control2: CGPoint(x: 20.9577, y: 9.38291))
                    path.addCurve(to: CGPoint(x: 18.983, y: 11.9995), control1: CGPoint(x: 19.3547, y: 10.522), control2: CGPoint(x: 18.983, y: 11.2369))
                    path.addCurve(to: CGPoint(x: 19.979, y: 13.915), control1: CGPoint(x: 18.983, y: 12.7621), control2: CGPoint(x: 19.3547, y: 13.477))
                    path.addCurve(to: CGPoint(x: 20.6425, y: 16.9879), control1: CGPoint(x: 20.9577, y: 14.6161), control2: CGPoint(x: 21.2448, y: 15.9454))
                    path.addCurve(to: CGPoint(x: 17.649, y: 17.948), control1: CGPoint(x: 20.0402, y: 18.0304), control2: CGPoint(x: 18.7452, y: 18.4457))
                    path.addCurve(to: CGPoint(x: 15.4915, y: 18.0423), control1: CGPoint(x: 16.9574, y: 17.6259), control2: CGPoint(x: 16.1523, y: 17.6611))
                    path.addCurve(to: CGPoint(x: 14.33, y: 19.863), control1: CGPoint(x: 14.8307, y: 18.4236), control2: CGPoint(x: 14.3972, y: 19.1031))
                    path.addCurve(to: CGPoint(x: 12.0005, y: 21.9816), control1: CGPoint(x: 14.2158, y: 21.0642), control2: CGPoint(x: 13.2071, y: 21.9816))
                    path.addCurve(to: CGPoint(x: 9.671, y: 19.863), control1: CGPoint(x: 10.7939, y: 21.9816), control2: CGPoint(x: 9.78517, y: 21.0642))
                    path.addCurve(to: CGPoint(x: 8.50923, y: 18.0417), control1: CGPoint(x: 9.60391, y: 19.1028), control2: CGPoint(x: 9.17032, y: 18.423))
                    path.addCurve(to: CGPoint(x: 6.351, y: 17.948), control1: CGPoint(x: 7.84815, y: 17.6604), control2: CGPoint(x: 7.04265, y: 17.6254))
                    path.addCurve(to: CGPoint(x: 3.35748, y: 16.9879), control1: CGPoint(x: 5.25475, y: 18.4457), control2: CGPoint(x: 3.95975, y: 18.0304))
                    path.addCurve(to: CGPoint(x: 4.021, y: 13.915), control1: CGPoint(x: 2.75521, y: 15.9454), control2: CGPoint(x: 3.04225, y: 14.6161))
                    path.addCurve(to: CGPoint(x: 5.01695, y: 11.9995), control1: CGPoint(x: 4.6453, y: 13.477), control2: CGPoint(x: 5.01695, y: 12.7621))
                    path.addCurve(to: CGPoint(x: 4.021, y: 10.084), control1: CGPoint(x: 5.01695, y: 11.2369), control2: CGPoint(x: 4.6453, y: 10.522))
                    path.addCurve(to: CGPoint(x: 3.35898, y: 7.01271), control1: CGPoint(x: 3.04368, y: 9.3826), control2: CGPoint(x: 2.7574, y: 8.05445))
                    path.addCurve(to: CGPoint(x: 6.35, y: 6.051), control1: CGPoint(x: 3.96057, y: 5.97098), control2: CGPoint(x: 5.25401, y: 5.55509))
                    path.addCurve(to: CGPoint(x: 8.50754, y: 5.95668), control1: CGPoint(x: 7.04155, y: 6.37315), control2: CGPoint(x: 7.84673, y: 6.33795))
                    path.addCurve(to: CGPoint(x: 9.669, y: 4.136), control1: CGPoint(x: 9.16834, y: 5.57541), control2: CGPoint(x: 9.60179, y: 4.89594))
                    path.addEllipse(in: CGRect(x: 9, y: 9, width: 6, height: 6))
                })
            }
        case .actionEdit:
            return Path { outline in
                outline.addPath(Self.stroke(width: 1.75) { path in
                    path.move(to: CGPoint(x: 21.174, y: 6.812))
                    path.addCurve(to: CGPoint(x: 21.1745, y: 2.8255), control1: CGPoint(x: 22.275, y: 5.7113), control2: CGPoint(x: 22.2752, y: 3.92648))
                    path.addCurve(to: CGPoint(x: 17.188, y: 2.825), control1: CGPoint(x: 20.0738, y: 1.72452), control2: CGPoint(x: 18.289, y: 1.7243))
                    path.addLine(to: CGPoint(x: 3.842, y: 16.174))
                    path.addCurve(to: CGPoint(x: 3.342, y: 17.004), control1: CGPoint(x: 3.60982, y: 16.4055), control2: CGPoint(x: 3.43811, y: 16.6905))
                    path.addLine(to: CGPoint(x: 2.021, y: 21.356))
                    path.addCurve(to: CGPoint(x: 2.1468, y: 21.853), control1: CGPoint(x: 1.96835, y: 21.5322), control2: CGPoint(x: 2.01666, y: 21.7231))
                    path.addCurve(to: CGPoint(x: 2.644, y: 21.978), control1: CGPoint(x: 2.27693, y: 21.9829), control2: CGPoint(x: 2.46789, y: 22.0309))
                    path.addLine(to: CGPoint(x: 6.997, y: 20.658))
                    path.addCurve(to: CGPoint(x: 7.827, y: 20.161), control1: CGPoint(x: 7.31017, y: 20.5628), control2: CGPoint(x: 7.59517, y: 20.3921))
                    path.closeSubpath()
                    path.move(to: CGPoint(x: 15, y: 5))
                    path.addLine(to: CGPoint(x: 19, y: 9))
                })
            }
        case .actionSearch:
            return Path { outline in
                outline.addPath(Self.stroke(width: 1.75) { path in
                    path.move(to: CGPoint(x: 21, y: 21))
                    path.addLine(to: CGPoint(x: 16.66, y: 16.66))
                    path.addEllipse(in: CGRect(x: 3, y: 3, width: 16, height: 16))
                })
            }
        case .actionSort:
            return Path { outline in
                outline.addPath(Self.stroke(width: 1.75) { path in
                    path.move(to: CGPoint(x: 21, y: 16))
                    path.addLine(to: CGPoint(x: 17, y: 20))
                    path.addLine(to: CGPoint(x: 13, y: 16))
                    path.move(to: CGPoint(x: 17, y: 20))
                    path.addLine(to: CGPoint(x: 17, y: 4))
                    path.move(to: CGPoint(x: 3, y: 8))
                    path.addLine(to: CGPoint(x: 7, y: 4))
                    path.addLine(to: CGPoint(x: 11, y: 8))
                    path.move(to: CGPoint(x: 7, y: 4))
                    path.addLine(to: CGPoint(x: 7, y: 20))
                })
            }
        case .actionFilter:
            return Path { outline in
                outline.addPath(Self.stroke(width: 1.75) { path in
                    path.move(to: CGPoint(x: 2, y: 5))
                    path.addLine(to: CGPoint(x: 22, y: 5))
                    path.move(to: CGPoint(x: 6, y: 12))
                    path.addLine(to: CGPoint(x: 18, y: 12))
                    path.move(to: CGPoint(x: 9, y: 19))
                    path.addLine(to: CGPoint(x: 15, y: 19))
                })
            }
        case .actionOpen:
            return Path { outline in
                outline.addPath(Self.stroke(width: 1.75) { path in
                    path.move(to: CGPoint(x: 15, y: 3))
                    path.addLine(to: CGPoint(x: 21, y: 3))
                    path.addLine(to: CGPoint(x: 21, y: 9))
                    path.move(to: CGPoint(x: 10, y: 14))
                    path.addLine(to: CGPoint(x: 21, y: 3))
                    path.move(to: CGPoint(x: 18, y: 13))
                    path.addLine(to: CGPoint(x: 18, y: 19))
                    path.addCurve(to: CGPoint(x: 16, y: 21), control1: CGPoint(x: 18, y: 20.1046), control2: CGPoint(x: 17.1046, y: 21))
                    path.addLine(to: CGPoint(x: 5, y: 21))
                    path.addCurve(to: CGPoint(x: 3, y: 19), control1: CGPoint(x: 3.89543, y: 21), control2: CGPoint(x: 3, y: 20.1046))
                    path.addLine(to: CGPoint(x: 3, y: 8))
                    path.addCurve(to: CGPoint(x: 5, y: 6), control1: CGPoint(x: 3, y: 6.89543), control2: CGPoint(x: 3.89543, y: 6))
                    path.addLine(to: CGPoint(x: 11, y: 6))
                })
            }
        case .actionConfirm:
            return Path { outline in
                outline.addPath(Self.stroke(width: 1.75) { path in
                    path.move(to: CGPoint(x: 20, y: 6))
                    path.addLine(to: CGPoint(x: 9, y: 17))
                    path.addLine(to: CGPoint(x: 4, y: 12))
                })
            }
        case .actionRestore:
            return Path { outline in
                outline.addPath(Self.stroke(width: 1.75) { path in
                    path.addRoundedRect(in: CGRect(x: 2, y: 3, width: 20, height: 5), cornerSize: CGSize(width: 1, height: 1), style: .circular)
                    path.move(to: CGPoint(x: 4, y: 8))
                    path.addLine(to: CGPoint(x: 4, y: 19))
                    path.addCurve(to: CGPoint(x: 6, y: 21), control1: CGPoint(x: 4, y: 20.1046), control2: CGPoint(x: 4.89543, y: 21))
                    path.addLine(to: CGPoint(x: 8, y: 21))
                    path.move(to: CGPoint(x: 20, y: 8))
                    path.addLine(to: CGPoint(x: 20, y: 19))
                    path.addCurve(to: CGPoint(x: 18, y: 21), control1: CGPoint(x: 20, y: 20.1046), control2: CGPoint(x: 19.1046, y: 21))
                    path.addLine(to: CGPoint(x: 16, y: 21))
                    path.move(to: CGPoint(x: 9, y: 15))
                    path.addLine(to: CGPoint(x: 12, y: 12))
                    path.addLine(to: CGPoint(x: 15, y: 15))
                    path.move(to: CGPoint(x: 12, y: 12))
                    path.addLine(to: CGPoint(x: 12, y: 21))
                })
            }
        case .actionGenerate:
            return Path { outline in
                outline.addPath(Self.stroke(width: 1.75) { path in
                    path.addRoundedRect(in: CGRect(x: 2, y: 10, width: 12, height: 12), cornerSize: CGSize(width: 2, height: 2), style: .circular)
                    path.move(to: CGPoint(x: 17.92, y: 14))
                    path.addLine(to: CGPoint(x: 21.42, y: 10.5))
                    path.addCurve(to: CGPoint(x: 21.42, y: 7.5), control1: CGPoint(x: 22.1885, y: 9.64766), control2: CGPoint(x: 22.1885, y: 8.35234))
                    path.addLine(to: CGPoint(x: 16.42, y: 2.58))
                    path.addCurve(to: CGPoint(x: 13.42, y: 2.58), control1: CGPoint(x: 15.5677, y: 1.81148), control2: CGPoint(x: 14.2723, y: 1.81148))
                    path.addLine(to: CGPoint(x: 10, y: 6))
                    path.move(to: CGPoint(x: 6, y: 18))
                    path.addLine(to: CGPoint(x: 6.01, y: 18))
                    path.move(to: CGPoint(x: 10, y: 14))
                    path.addLine(to: CGPoint(x: 10.01, y: 14))
                    path.move(to: CGPoint(x: 15, y: 6))
                    path.addLine(to: CGPoint(x: 15.01, y: 6))
                    path.move(to: CGPoint(x: 18, y: 9))
                    path.addLine(to: CGPoint(x: 18.01, y: 9))
                })
            }
        case .actionRegenerate:
            return Path { outline in
                outline.addPath(Self.stroke(width: 1.75) { path in
                    path.move(to: CGPoint(x: 3, y: 12))
                    path.addCurve(to: CGPoint(x: 12, y: 3), control1: CGPoint(x: 3, y: 7.02944), control2: CGPoint(x: 7.02944, y: 3))
                    path.addCurve(to: CGPoint(x: 18.74, y: 5.74), control1: CGPoint(x: 14.516, y: 3.00947), control2: CGPoint(x: 16.931, y: 3.99122))
                    path.addLine(to: CGPoint(x: 21, y: 8))
                    path.move(to: CGPoint(x: 21, y: 3))
                    path.addLine(to: CGPoint(x: 21, y: 8))
                    path.addLine(to: CGPoint(x: 16, y: 8))
                    path.move(to: CGPoint(x: 21, y: 12))
                    path.addCurve(to: CGPoint(x: 12, y: 21), control1: CGPoint(x: 21, y: 16.9706), control2: CGPoint(x: 16.9706, y: 21))
                    path.addCurve(to: CGPoint(x: 5.26, y: 18.26), control1: CGPoint(x: 9.48395, y: 20.9905), control2: CGPoint(x: 7.06897, y: 20.0088))
                    path.addLine(to: CGPoint(x: 3, y: 16))
                    path.move(to: CGPoint(x: 8, y: 16))
                    path.addLine(to: CGPoint(x: 3, y: 16))
                    path.addLine(to: CGPoint(x: 3, y: 21))
                })
            }
        case .themeSystem:
            return Path { outline in
                outline.addPath(Self.stroke(width: 1.75) { path in
                    path.addRoundedRect(in: CGRect(x: 2, y: 3, width: 20, height: 14), cornerSize: CGSize(width: 2, height: 2), style: .circular)
                    path.move(to: CGPoint(x: 8, y: 21))
                    path.addLine(to: CGPoint(x: 16, y: 21))
                    path.move(to: CGPoint(x: 12, y: 17))
                    path.addLine(to: CGPoint(x: 12, y: 21))
                })
            }
        case .themeLight:
            return Path { outline in
                outline.addPath(Self.stroke(width: 1.75) { path in
                    path.addEllipse(in: CGRect(x: 8, y: 8, width: 8, height: 8))
                    path.move(to: CGPoint(x: 12, y: 2))
                    path.addLine(to: CGPoint(x: 12, y: 4))
                    path.move(to: CGPoint(x: 12, y: 20))
                    path.addLine(to: CGPoint(x: 12, y: 22))
                    path.move(to: CGPoint(x: 4.93, y: 4.93))
                    path.addLine(to: CGPoint(x: 6.34, y: 6.34))
                    path.move(to: CGPoint(x: 17.66, y: 17.66))
                    path.addLine(to: CGPoint(x: 19.07, y: 19.07))
                    path.move(to: CGPoint(x: 2, y: 12))
                    path.addLine(to: CGPoint(x: 4, y: 12))
                    path.move(to: CGPoint(x: 20, y: 12))
                    path.addLine(to: CGPoint(x: 22, y: 12))
                    path.move(to: CGPoint(x: 6.34, y: 17.66))
                    path.addLine(to: CGPoint(x: 4.93, y: 19.07))
                    path.move(to: CGPoint(x: 19.07, y: 4.93))
                    path.addLine(to: CGPoint(x: 17.66, y: 6.34))
                })
            }
        case .themeDark:
            return Path { outline in
                outline.addPath(Self.stroke(width: 1.75) { path in
                    path.move(to: CGPoint(x: 20.985, y: 12.486))
                    path.addCurve(to: CGPoint(x: 11.8366, y: 20.9994), control1: CGPoint(x: 20.7239, y: 17.3235), control2: CGPoint(x: 16.6804, y: 21.0863))
                    path.addCurve(to: CGPoint(x: 2.99955, y: 12.1633), control1: CGPoint(x: 6.99286, y: 20.9125), control2: CGPoint(x: 3.08698, y: 17.007))
                    path.addCurve(to: CGPoint(x: 11.512, y: 3.014), control1: CGPoint(x: 2.91213, y: 7.31953), control2: CGPoint(x: 6.67453, y: 3.27565))
                    path.addCurve(to: CGPoint(x: 11.914, y: 3.817), control1: CGPoint(x: 11.917, y: 2.992), control2: CGPoint(x: 12.129, y: 3.474))
                    path.addCurve(to: CGPoint(x: 12.7593, y: 11.2397), control1: CGPoint(x: 10.4332, y: 6.18626), control2: CGPoint(x: 10.7837, y: 9.26405))
                    path.addCurve(to: CGPoint(x: 20.182, y: 12.085), control1: CGPoint(x: 14.7349, y: 13.2153), control2: CGPoint(x: 17.8127, y: 13.5658))
                    path.addCurve(to: CGPoint(x: 20.985, y: 12.486), control1: CGPoint(x: 20.526, y: 11.87), control2: CGPoint(x: 21.007, y: 12.081))
                })
            }
        case .keyEnter:
            return Path { outline in
                outline.addPath(Self.stroke(width: 1.75) { path in
                    path.move(to: CGPoint(x: 20, y: 4))
                    path.addLine(to: CGPoint(x: 20, y: 11))
                    path.addCurve(to: CGPoint(x: 16, y: 15), control1: CGPoint(x: 20, y: 13.2091), control2: CGPoint(x: 18.2091, y: 15))
                    path.addLine(to: CGPoint(x: 4, y: 15))
                    path.move(to: CGPoint(x: 9, y: 10))
                    path.addLine(to: CGPoint(x: 4, y: 15))
                    path.addLine(to: CGPoint(x: 9, y: 20))
                })
            }
        case .stateBiometric:
            return Path { outline in
                outline.addPath(Self.stroke(width: 1.75) { path in
                    path.move(to: CGPoint(x: 12, y: 10))
                    path.addCurve(to: CGPoint(x: 10, y: 12), control1: CGPoint(x: 10.8954, y: 10), control2: CGPoint(x: 10, y: 10.8954))
                    path.addCurve(to: CGPoint(x: 9.74, y: 16), control1: CGPoint(x: 10, y: 13.02), control2: CGPoint(x: 9.9, y: 14.51))
                    path.move(to: CGPoint(x: 14, y: 13.12))
                    path.addCurve(to: CGPoint(x: 13, y: 22), control1: CGPoint(x: 14, y: 15.5), control2: CGPoint(x: 14, y: 19.5))
                    path.move(to: CGPoint(x: 17.29, y: 21.02))
                    path.addCurve(to: CGPoint(x: 17.79, y: 18), control1: CGPoint(x: 17.41, y: 20.42), control2: CGPoint(x: 17.72, y: 18.72))
                    path.move(to: CGPoint(x: 2, y: 12))
                    path.addCurve(to: CGPoint(x: 8.83772, y: 2.51317), control1: CGPoint(x: 2, y: 7.6957), control2: CGPoint(x: 4.7543, y: 3.87431))
                    path.addCurve(to: CGPoint(x: 20, y: 6), control1: CGPoint(x: 12.9211, y: 1.15203), control2: CGPoint(x: 17.4174, y: 2.55656))
                    path.move(to: CGPoint(x: 2, y: 16))
                    path.addLine(to: CGPoint(x: 2.01, y: 16))
                    path.move(to: CGPoint(x: 21.8, y: 16))
                    path.addCurve(to: CGPoint(x: 21.8, y: 10), control1: CGPoint(x: 22, y: 14), control2: CGPoint(x: 21.931, y: 10.646))
                    path.move(to: CGPoint(x: 5, y: 19.5))
                    path.addCurve(to: CGPoint(x: 6, y: 12), control1: CGPoint(x: 5.5, y: 18), control2: CGPoint(x: 6, y: 15))
                    path.addCurve(to: CGPoint(x: 6.34, y: 10), control1: CGPoint(x: 5.99899, y: 11.3189), control2: CGPoint(x: 6.11397, y: 10.6425))
                    path.move(to: CGPoint(x: 8.65, y: 22))
                    path.addCurve(to: CGPoint(x: 9.22, y: 20), control1: CGPoint(x: 8.86, y: 21.34), control2: CGPoint(x: 9.1, y: 20.68))
                    path.move(to: CGPoint(x: 9, y: 6.8))
                    path.addCurve(to: CGPoint(x: 15.0017, y: 6.80096), control1: CGPoint(x: 10.857, y: 5.72786), control2: CGPoint(x: 13.145, y: 5.72823))
                    path.addCurve(to: CGPoint(x: 18, y: 12), control1: CGPoint(x: 16.8583, y: 7.8737), control2: CGPoint(x: 18.0014, y: 9.85572))
                    path.addLine(to: CGPoint(x: 18, y: 14))
                })
            }
        case .stateSynced:
            return Path { outline in
                outline.addPath(Self.stroke(width: 1.75) { path in
                    path.move(to: CGPoint(x: 17, y: 15))
                    path.addLine(to: CGPoint(x: 11.5, y: 20.5))
                    path.addLine(to: CGPoint(x: 9, y: 18))
                    path.move(to: CGPoint(x: 5.516, y: 16.07))
                    path.addCurve(to: CGPoint(x: 2.22089, y: 8.26145), control1: CGPoint(x: 2.78768, y: 14.5034), control2: CGPoint(x: 1.4397, y: 11.309))
                    path.addCurve(to: CGPoint(x: 8.86602, y: 3.00088), control1: CGPoint(x: 3.00208, y: 5.21386), control2: CGPoint(x: 5.72049, y: 3.06185))
                    path.addCurve(to: CGPoint(x: 15.71, y: 8), control1: CGPoint(x: 12.0115, y: 2.93992), control2: CGPoint(x: 14.8113, y: 4.98497))
                    path.addLine(to: CGPoint(x: 17.5, y: 8))
                    path.addCurve(to: CGPoint(x: 21.5601, y: 10.5599), control1: CGPoint(x: 19.2335, y: 8.00006), control2: CGPoint(x: 20.8128, y: 8.99581))
                    path.addCurve(to: CGPoint(x: 21.001, y: 15.327), control1: CGPoint(x: 22.3075, y: 12.124), control2: CGPoint(x: 22.09, y: 13.9783))
                })
            }
        case .navAllItems:
            return Path { outline in
                outline.addPath(Self.stroke(width: 1.75) { path in
                    path.move(to: CGPoint(x: 12.83, y: 2.18))
                    path.addCurve(to: CGPoint(x: 11.17, y: 2.18), control1: CGPoint(x: 12.3028, y: 1.93952), control2: CGPoint(x: 11.6972, y: 1.93952))
                    path.addLine(to: CGPoint(x: 2.6, y: 6.08))
                    path.addCurve(to: CGPoint(x: 2.00345, y: 6.995), control1: CGPoint(x: 2.23743, y: 6.23987), control2: CGPoint(x: 2.00345, y: 6.59875))
                    path.addCurve(to: CGPoint(x: 2.6, y: 7.91), control1: CGPoint(x: 2.00345, y: 7.39125), control2: CGPoint(x: 2.23743, y: 7.75013))
                    path.addLine(to: CGPoint(x: 11.18, y: 11.82))
                    path.addCurve(to: CGPoint(x: 12.84, y: 11.82), control1: CGPoint(x: 11.7072, y: 12.0605), control2: CGPoint(x: 12.3128, y: 12.0605))
                    path.addLine(to: CGPoint(x: 21.42, y: 7.92))
                    path.addCurve(to: CGPoint(x: 22.0165, y: 7.005), control1: CGPoint(x: 21.7826, y: 7.76013), control2: CGPoint(x: 22.0165, y: 7.40125))
                    path.addCurve(to: CGPoint(x: 21.42, y: 6.09), control1: CGPoint(x: 22.0165, y: 6.60875), control2: CGPoint(x: 21.7826, y: 6.24987))
                    path.closeSubpath()
                    path.move(to: CGPoint(x: 2, y: 12))
                    path.addCurve(to: CGPoint(x: 2.58, y: 12.91), control1: CGPoint(x: 1.99903, y: 12.3906), control2: CGPoint(x: 2.22555, y: 12.746))
                    path.addLine(to: CGPoint(x: 11.18, y: 16.82))
                    path.addCurve(to: CGPoint(x: 12.83, y: 16.82), control1: CGPoint(x: 11.7044, y: 17.0574), control2: CGPoint(x: 12.3056, y: 17.0574))
                    path.addLine(to: CGPoint(x: 21.41, y: 12.92))
                    path.addCurve(to: CGPoint(x: 22, y: 12), control1: CGPoint(x: 21.7717, y: 12.7574), control2: CGPoint(x: 22.0031, y: 12.3965))
                    path.move(to: CGPoint(x: 2, y: 17))
                    path.addCurve(to: CGPoint(x: 2.58, y: 17.91), control1: CGPoint(x: 1.99903, y: 17.3906), control2: CGPoint(x: 2.22555, y: 17.746))
                    path.addLine(to: CGPoint(x: 11.18, y: 21.82))
                    path.addCurve(to: CGPoint(x: 12.83, y: 21.82), control1: CGPoint(x: 11.7044, y: 22.0574), control2: CGPoint(x: 12.3056, y: 22.0574))
                    path.addLine(to: CGPoint(x: 21.41, y: 17.92))
                    path.addCurve(to: CGPoint(x: 22, y: 17), control1: CGPoint(x: 21.7717, y: 17.7574), control2: CGPoint(x: 22.0031, y: 17.3965))
                })
            }
        case .navBackup:
            return Path { outline in
                outline.addPath(Self.stroke(width: 1.75) { path in
                    path.addEllipse(in: CGRect(x: 3, y: 2, width: 18, height: 6))
                    path.move(to: CGPoint(x: 3, y: 12))
                    path.addCurve(to: CGPoint(x: 8, y: 14.69), control1: CGPoint(x: 2.99706, y: 13.1406), control2: CGPoint(x: 4.93475, y: 14.1831))
                    path.move(to: CGPoint(x: 21, y: 9.3))
                    path.addLine(to: CGPoint(x: 21, y: 5))
                    path.move(to: CGPoint(x: 3, y: 5))
                    path.addLine(to: CGPoint(x: 3, y: 19))
                    path.addCurve(to: CGPoint(x: 9.47, y: 21.88), control1: CGPoint(x: 2.9987, y: 20.3324), control2: CGPoint(x: 5.63396, y: 21.5054))
                    path.move(to: CGPoint(x: 12, y: 12))
                    path.addLine(to: CGPoint(x: 12, y: 16))
                    path.addLine(to: CGPoint(x: 16, y: 16))
                    path.move(to: CGPoint(x: 13, y: 20))
                    path.addCurve(to: CGPoint(x: 18.5811, y: 21.7434), control1: CGPoint(x: 14.2913, y: 21.7217), control2: CGPoint(x: 16.5394, y: 22.424))
                    path.addCurve(to: CGPoint(x: 22, y: 17), control1: CGPoint(x: 20.6228, y: 21.0628), control2: CGPoint(x: 22, y: 19.1522))
                    path.addCurve(to: CGPoint(x: 17.5, y: 12.5), control1: CGPoint(x: 22, y: 14.5147), control2: CGPoint(x: 19.9853, y: 12.5))
                    path.addCurve(to: CGPoint(x: 14.09, y: 13.91), control1: CGPoint(x: 16.17, y: 12.5), control2: CGPoint(x: 14.96, y: 13.04))
                    path.addLine(to: CGPoint(x: 12, y: 16))
                })
            }
        case .navVault:
            return Path { outline in
                outline.addPath(Self.stroke(width: 1.75) { path in
                    path.addRoundedRect(in: CGRect(x: 3, y: 3, width: 18, height: 18), cornerSize: CGSize(width: 2, height: 2), style: .circular)
                    path.addEllipse(in: CGRect(x: 7, y: 7, width: 1, height: 1))
                    path.move(to: CGPoint(x: 7.9, y: 7.9))
                    path.addLine(to: CGPoint(x: 10.6, y: 10.6))
                    path.addEllipse(in: CGRect(x: 16, y: 7, width: 1, height: 1))
                    path.move(to: CGPoint(x: 13.4, y: 10.6))
                    path.addLine(to: CGPoint(x: 16.1, y: 7.9))
                    path.addEllipse(in: CGRect(x: 7, y: 16, width: 1, height: 1))
                    path.move(to: CGPoint(x: 7.9, y: 16.1))
                    path.addLine(to: CGPoint(x: 10.6, y: 13.4))
                    path.addEllipse(in: CGRect(x: 16, y: 16, width: 1, height: 1))
                    path.move(to: CGPoint(x: 13.4, y: 13.4))
                    path.addLine(to: CGPoint(x: 16.1, y: 16.1))
                    path.addEllipse(in: CGRect(x: 10, y: 10, width: 4, height: 4))
                })
            }
        case .vaultHome:
            return Path { outline in
                outline.addPath(Self.stroke(width: 1.75) { path in
                    path.move(to: CGPoint(x: 15, y: 21))
                    path.addLine(to: CGPoint(x: 15, y: 13))
                    path.addCurve(to: CGPoint(x: 14, y: 12), control1: CGPoint(x: 15, y: 12.4477), control2: CGPoint(x: 14.5523, y: 12))
                    path.addLine(to: CGPoint(x: 10, y: 12))
                    path.addCurve(to: CGPoint(x: 9, y: 13), control1: CGPoint(x: 9.44772, y: 12), control2: CGPoint(x: 9, y: 12.4477))
                    path.addLine(to: CGPoint(x: 9, y: 21))
                    path.move(to: CGPoint(x: 3, y: 10))
                    path.addCurve(to: CGPoint(x: 3.709, y: 8.472), control1: CGPoint(x: 2.99986, y: 9.41113), control2: CGPoint(x: 3.25924, y: 8.85212))
                    path.addLine(to: CGPoint(x: 10.709, y: 2.472))
                    path.addCurve(to: CGPoint(x: 13.291, y: 2.472), control1: CGPoint(x: 11.4544, y: 1.84203), control2: CGPoint(x: 12.5456, y: 1.84203))
                    path.addLine(to: CGPoint(x: 20.291, y: 8.472))
                    path.addCurve(to: CGPoint(x: 21, y: 10), control1: CGPoint(x: 20.7408, y: 8.85212), control2: CGPoint(x: 21.0001, y: 9.41113))
                    path.addLine(to: CGPoint(x: 21, y: 19))
                    path.addCurve(to: CGPoint(x: 19, y: 21), control1: CGPoint(x: 21, y: 20.1046), control2: CGPoint(x: 20.1046, y: 21))
                    path.addLine(to: CGPoint(x: 5, y: 21))
                    path.addCurve(to: CGPoint(x: 3, y: 19), control1: CGPoint(x: 3.89543, y: 21), control2: CGPoint(x: 3, y: 20.1046))
                    path.closeSubpath()
                })
            }
        case .vaultWork:
            return Path { outline in
                outline.addPath(Self.stroke(width: 1.75) { path in
                    path.move(to: CGPoint(x: 12, y: 12))
                    path.addLine(to: CGPoint(x: 12.01, y: 12))
                    path.move(to: CGPoint(x: 16, y: 6))
                    path.addLine(to: CGPoint(x: 16, y: 4))
                    path.addCurve(to: CGPoint(x: 14, y: 2), control1: CGPoint(x: 16, y: 2.89543), control2: CGPoint(x: 15.1046, y: 2))
                    path.addLine(to: CGPoint(x: 10, y: 2))
                    path.addCurve(to: CGPoint(x: 8, y: 4), control1: CGPoint(x: 8.89543, y: 2), control2: CGPoint(x: 8, y: 2.89543))
                    path.addLine(to: CGPoint(x: 8, y: 6))
                    path.move(to: CGPoint(x: 22, y: 13))
                    path.addCurve(to: CGPoint(x: 2, y: 13), control1: CGPoint(x: 15.9347, y: 17.0044), control2: CGPoint(x: 8.06535, y: 17.0044))
                    path.addRoundedRect(in: CGRect(x: 2, y: 6, width: 20, height: 14), cornerSize: CGSize(width: 2, height: 2), style: .circular)
                })
            }
        case .vaultFamily:
            return Path { outline in
                outline.addPath(Self.stroke(width: 1.75) { path in
                    path.move(to: CGPoint(x: 16, y: 21))
                    path.addLine(to: CGPoint(x: 16, y: 19))
                    path.addCurve(to: CGPoint(x: 12, y: 15), control1: CGPoint(x: 16, y: 16.7909), control2: CGPoint(x: 14.2091, y: 15))
                    path.addLine(to: CGPoint(x: 6, y: 15))
                    path.addCurve(to: CGPoint(x: 2, y: 19), control1: CGPoint(x: 3.79086, y: 15), control2: CGPoint(x: 2, y: 16.7909))
                    path.addLine(to: CGPoint(x: 2, y: 21))
                    path.move(to: CGPoint(x: 16, y: 3.128))
                    path.addCurve(to: CGPoint(x: 18.9962, y: 7), control1: CGPoint(x: 17.7642, y: 3.58536), control2: CGPoint(x: 18.9962, y: 5.17747))
                    path.addCurve(to: CGPoint(x: 16, y: 10.872), control1: CGPoint(x: 18.9962, y: 8.82253), control2: CGPoint(x: 17.7642, y: 10.4146))
                    path.move(to: CGPoint(x: 22, y: 21))
                    path.addLine(to: CGPoint(x: 22, y: 19))
                    path.addCurve(to: CGPoint(x: 19, y: 15.13), control1: CGPoint(x: 21.9986, y: 17.1771), control2: CGPoint(x: 20.765, y: 15.5857))
                    path.addEllipse(in: CGRect(x: 5, y: 3, width: 8, height: 8))
                })
            }
        case .vaultServers:
            return Path { outline in
                outline.addPath(Self.stroke(width: 1.75) { path in
                    path.addRoundedRect(in: CGRect(x: 2, y: 2, width: 20, height: 8), cornerSize: CGSize(width: 2, height: 2), style: .circular)
                    path.addRoundedRect(in: CGRect(x: 2, y: 14, width: 20, height: 8), cornerSize: CGSize(width: 2, height: 2), style: .circular)
                    path.move(to: CGPoint(x: 6, y: 6))
                    path.addLine(to: CGPoint(x: 6.01, y: 6))
                    path.move(to: CGPoint(x: 6, y: 18))
                    path.addLine(to: CGPoint(x: 6.01, y: 18))
                })
            }
        case .vaultTravel:
            return Path { outline in
                outline.addPath(Self.stroke(width: 1.75) { path in
                    path.move(to: CGPoint(x: 17.8, y: 19.2))
                    path.addLine(to: CGPoint(x: 16, y: 11))
                    path.addLine(to: CGPoint(x: 19.5, y: 7.5))
                    path.addCurve(to: CGPoint(x: 21, y: 3), control1: CGPoint(x: 21, y: 6), control2: CGPoint(x: 21.5, y: 4))
                    path.addCurve(to: CGPoint(x: 16.5, y: 4.5), control1: CGPoint(x: 20, y: 2.5), control2: CGPoint(x: 18, y: 3))
                    path.addLine(to: CGPoint(x: 13, y: 8))
                    path.addLine(to: CGPoint(x: 4.8, y: 6.2))
                    path.addCurve(to: CGPoint(x: 3.7, y: 6.7), control1: CGPoint(x: 4.3, y: 6.1), control2: CGPoint(x: 3.9, y: 6.3))
                    path.addLine(to: CGPoint(x: 3.4, y: 7.2))
                    path.addCurve(to: CGPoint(x: 3.7, y: 8.5), control1: CGPoint(x: 3.2, y: 7.7), control2: CGPoint(x: 3.3, y: 8.2))
                    path.addLine(to: CGPoint(x: 9, y: 12))
                    path.addLine(to: CGPoint(x: 7, y: 15))
                    path.addLine(to: CGPoint(x: 4, y: 15))
                    path.addLine(to: CGPoint(x: 3, y: 16))
                    path.addLine(to: CGPoint(x: 6, y: 18))
                    path.addLine(to: CGPoint(x: 8, y: 21))
                    path.addLine(to: CGPoint(x: 9, y: 20))
                    path.addLine(to: CGPoint(x: 9, y: 17))
                    path.addLine(to: CGPoint(x: 12, y: 15))
                    path.addLine(to: CGPoint(x: 15.5, y: 20.3))
                    path.addCurve(to: CGPoint(x: 16.8, y: 20.6), control1: CGPoint(x: 15.8, y: 20.7), control2: CGPoint(x: 16.3, y: 20.8))
                    path.addLine(to: CGPoint(x: 17.3, y: 20.4))
                    path.addCurve(to: CGPoint(x: 17.8, y: 19.2), control1: CGPoint(x: 17.7, y: 20.1), control2: CGPoint(x: 17.9, y: 19.7))
                    path.closeSubpath()
                })
            }
        case .statusInfo:
            return Path { outline in
                outline.addPath(Self.stroke(width: 1.75) { path in
                    path.addRoundedRect(in: CGRect(x: 3, y: 3, width: 18, height: 18), cornerSize: CGSize(width: 2, height: 2), style: .circular)
                    path.move(to: CGPoint(x: 12, y: 16))
                    path.addLine(to: CGPoint(x: 12, y: 12))
                    path.move(to: CGPoint(x: 12, y: 8))
                    path.addLine(to: CGPoint(x: 12.01, y: 8))
                })
            }
        case .statusWarning:
            return Path { outline in
                outline.addPath(Self.stroke(width: 1.75) { path in
                    path.move(to: CGPoint(x: 21.73, y: 18))
                    path.addLine(to: CGPoint(x: 13.73, y: 4))
                    path.addCurve(to: CGPoint(x: 11.99, y: 2.9861), control1: CGPoint(x: 13.3749, y: 3.37338), control2: CGPoint(x: 12.7103, y: 2.9861))
                    path.addCurve(to: CGPoint(x: 10.25, y: 4), control1: CGPoint(x: 11.2697, y: 2.9861), control2: CGPoint(x: 10.6051, y: 3.37338))
                    path.addLine(to: CGPoint(x: 2.25, y: 18))
                    path.addCurve(to: CGPoint(x: 2.25445, y: 20.0078), control1: CGPoint(x: 1.89109, y: 18.6216), control2: CGPoint(x: 1.89279, y: 19.3878))
                    path.addCurve(to: CGPoint(x: 4, y: 21), control1: CGPoint(x: 2.61611, y: 20.6278), control2: CGPoint(x: 3.28227, y: 21.0065))
                    path.addLine(to: CGPoint(x: 20, y: 21))
                    path.addCurve(to: CGPoint(x: 21.7305, y: 19.9991), control1: CGPoint(x: 20.7142, y: 20.9993), control2: CGPoint(x: 21.3737, y: 20.6178))
                    path.addCurve(to: CGPoint(x: 21.73, y: 18), control1: CGPoint(x: 22.0873, y: 19.3804), control2: CGPoint(x: 22.0871, y: 18.6185))
                    path.move(to: CGPoint(x: 12, y: 9))
                    path.addLine(to: CGPoint(x: 12, y: 13))
                    path.move(to: CGPoint(x: 12, y: 17))
                    path.addLine(to: CGPoint(x: 12.01, y: 17))
                })
            }
        case .statusDanger:
            return Path { outline in
                outline.addPath(Self.stroke(width: 1.75) { path in
                    path.move(to: CGPoint(x: 15, y: 9))
                    path.addLine(to: CGPoint(x: 9, y: 15))
                    path.move(to: CGPoint(x: 2.586, y: 16.726))
                    path.addCurve(to: CGPoint(x: 2, y: 15.312), control1: CGPoint(x: 2.2109, y: 16.351), control2: CGPoint(x: 2.00011, y: 15.8424))
                    path.addLine(to: CGPoint(x: 2, y: 8.688))
                    path.addCurve(to: CGPoint(x: 2.586, y: 7.274), control1: CGPoint(x: 2.00011, y: 8.15761), control2: CGPoint(x: 2.2109, y: 7.64899))
                    path.addLine(to: CGPoint(x: 7.274, y: 2.586))
                    path.addCurve(to: CGPoint(x: 8.688, y: 2), control1: CGPoint(x: 7.64899, y: 2.2109), control2: CGPoint(x: 8.15761, y: 2.00011))
                    path.addLine(to: CGPoint(x: 15.312, y: 2))
                    path.addCurve(to: CGPoint(x: 16.726, y: 2.586), control1: CGPoint(x: 15.8424, y: 2.00011), control2: CGPoint(x: 16.351, y: 2.2109))
                    path.addLine(to: CGPoint(x: 21.414, y: 7.274))
                    path.addCurve(to: CGPoint(x: 22, y: 8.688), control1: CGPoint(x: 21.7891, y: 7.64899), control2: CGPoint(x: 21.9999, y: 8.15761))
                    path.addLine(to: CGPoint(x: 22, y: 15.312))
                    path.addCurve(to: CGPoint(x: 21.414, y: 16.726), control1: CGPoint(x: 21.9999, y: 15.8424), control2: CGPoint(x: 21.7891, y: 16.351))
                    path.addLine(to: CGPoint(x: 16.726, y: 21.414))
                    path.addCurve(to: CGPoint(x: 15.312, y: 22), control1: CGPoint(x: 16.351, y: 21.7891), control2: CGPoint(x: 15.8424, y: 21.9999))
                    path.addLine(to: CGPoint(x: 8.688, y: 22))
                    path.addCurve(to: CGPoint(x: 7.274, y: 21.414), control1: CGPoint(x: 8.15761, y: 21.9999), control2: CGPoint(x: 7.64899, y: 21.7891))
                    path.closeSubpath()
                    path.move(to: CGPoint(x: 9, y: 9))
                    path.addLine(to: CGPoint(x: 15, y: 15))
                })
            }
        case .fieldEmail:
            return Path { outline in
                outline.addPath(Self.stroke(width: 1.75) { path in
                    path.addEllipse(in: CGRect(x: 8, y: 8, width: 8, height: 8))
                    path.move(to: CGPoint(x: 16, y: 8))
                    path.addLine(to: CGPoint(x: 16, y: 13))
                    path.addCurve(to: CGPoint(x: 19, y: 16), control1: CGPoint(x: 16, y: 14.6569), control2: CGPoint(x: 17.3431, y: 16))
                    path.addCurve(to: CGPoint(x: 22, y: 13), control1: CGPoint(x: 20.6569, y: 16), control2: CGPoint(x: 22, y: 14.6569))
                    path.addLine(to: CGPoint(x: 22, y: 12))
                    path.addCurve(to: CGPoint(x: 14.2975, y: 2.26751), control1: CGPoint(x: 22, y: 7.36222), control2: CGPoint(x: 18.8112, y: 3.33305))
                    path.addCurve(to: CGPoint(x: 3.05573, y: 7.52786), control1: CGPoint(x: 9.78382, y: 1.20197), control2: CGPoint(x: 5.1298, y: 3.37971))
                    path.addCurve(to: CGPoint(x: 5.59253, y: 19.6775), control1: CGPoint(x: 0.981652, y: 11.676), control2: CGPoint(x: 2.03187, y: 16.7059))
                    path.addCurve(to: CGPoint(x: 18, y: 20), control1: CGPoint(x: 9.15319, y: 22.6492), control2: CGPoint(x: 14.2898, y: 22.7827))
                })
            }
        case .fieldPassword:
            return Path { outline in
                outline.addPath(Self.stroke(width: 1.75) { path in
                    path.addRoundedRect(in: CGRect(x: 3, y: 3, width: 18, height: 18), cornerSize: CGSize(width: 2, height: 2), style: .circular)
                    path.move(to: CGPoint(x: 12, y: 8))
                    path.addLine(to: CGPoint(x: 12, y: 16))
                    path.move(to: CGPoint(x: 8.5, y: 14))
                    path.addLine(to: CGPoint(x: 15.5, y: 10))
                    path.move(to: CGPoint(x: 8.5, y: 10))
                    path.addLine(to: CGPoint(x: 15.5, y: 14))
                })
            }
        case .fieldUsername:
            return Path { outline in
                outline.addPath(Self.stroke(width: 1.75) { path in
                    path.move(to: CGPoint(x: 19, y: 21))
                    path.addLine(to: CGPoint(x: 19, y: 19))
                    path.addCurve(to: CGPoint(x: 15, y: 15), control1: CGPoint(x: 19, y: 16.7909), control2: CGPoint(x: 17.2091, y: 15))
                    path.addLine(to: CGPoint(x: 9, y: 15))
                    path.addCurve(to: CGPoint(x: 5, y: 19), control1: CGPoint(x: 6.79086, y: 15), control2: CGPoint(x: 5, y: 16.7909))
                    path.addLine(to: CGPoint(x: 5, y: 21))
                    path.addEllipse(in: CGRect(x: 8, y: 3, width: 8, height: 8))
                })
            }
        case .itemApiCredential:
            return Path { outline in
                outline.addPath(Self.stroke(width: 1.75) { path in
                    path.move(to: CGPoint(x: 8, y: 3))
                    path.addLine(to: CGPoint(x: 7, y: 3))
                    path.addCurve(to: CGPoint(x: 5, y: 5), control1: CGPoint(x: 5.89543, y: 3), control2: CGPoint(x: 5, y: 3.89543))
                    path.addLine(to: CGPoint(x: 5, y: 10))
                    path.addCurve(to: CGPoint(x: 3, y: 12), control1: CGPoint(x: 5, y: 11.1046), control2: CGPoint(x: 4.10457, y: 12))
                    path.addCurve(to: CGPoint(x: 5, y: 14), control1: CGPoint(x: 4.10457, y: 12), control2: CGPoint(x: 5, y: 12.8954))
                    path.addLine(to: CGPoint(x: 5, y: 19))
                    path.addCurve(to: CGPoint(x: 7, y: 21), control1: CGPoint(x: 5, y: 20.1), control2: CGPoint(x: 5.9, y: 21))
                    path.addLine(to: CGPoint(x: 8, y: 21))
                    path.move(to: CGPoint(x: 16, y: 21))
                    path.addLine(to: CGPoint(x: 17, y: 21))
                    path.addCurve(to: CGPoint(x: 19, y: 19), control1: CGPoint(x: 18.1046, y: 21), control2: CGPoint(x: 19, y: 20.1046))
                    path.addLine(to: CGPoint(x: 19, y: 14))
                    path.addCurve(to: CGPoint(x: 21, y: 12), control1: CGPoint(x: 19, y: 12.9), control2: CGPoint(x: 19.9, y: 12))
                    path.addCurve(to: CGPoint(x: 19, y: 10), control1: CGPoint(x: 19.8954, y: 12), control2: CGPoint(x: 19, y: 11.1046))
                    path.addLine(to: CGPoint(x: 19, y: 5))
                    path.addCurve(to: CGPoint(x: 17, y: 3), control1: CGPoint(x: 19, y: 3.89543), control2: CGPoint(x: 18.1046, y: 3))
                    path.addLine(to: CGPoint(x: 16, y: 3))
                })
            }
        case .itemCard:
            return Path { outline in
                outline.addPath(Self.stroke(width: 1.75) { path in
                    path.addRoundedRect(in: CGRect(x: 2, y: 5, width: 20, height: 14), cornerSize: CGSize(width: 2, height: 2), style: .circular)
                    path.move(to: CGPoint(x: 2, y: 10))
                    path.addLine(to: CGPoint(x: 22, y: 10))
                    path.move(to: CGPoint(x: 6, y: 14))
                    path.addLine(to: CGPoint(x: 8, y: 14))
                })
            }
        case .itemCertificate:
            return Path { outline in
                outline.addPath(Self.stroke(width: 1.75) { path in
                    path.move(to: CGPoint(x: 13, y: 22))
                    path.addLine(to: CGPoint(x: 18, y: 22))
                    path.addCurve(to: CGPoint(x: 20, y: 20), control1: CGPoint(x: 19.1046, y: 22), control2: CGPoint(x: 20, y: 21.1046))
                    path.addLine(to: CGPoint(x: 20, y: 8))
                    path.addCurve(to: CGPoint(x: 19.294, y: 6.294), control1: CGPoint(x: 20.0016, y: 7.35994), control2: CGPoint(x: 19.7474, y: 6.74577))
                    path.addLine(to: CGPoint(x: 15.706, y: 2.706))
                    path.addCurve(to: CGPoint(x: 14, y: 2), control1: CGPoint(x: 15.2542, y: 2.25259), control2: CGPoint(x: 14.6401, y: 1.99843))
                    path.addLine(to: CGPoint(x: 6, y: 2))
                    path.addCurve(to: CGPoint(x: 4, y: 4), control1: CGPoint(x: 4.89543, y: 2), control2: CGPoint(x: 4, y: 2.89543))
                    path.addLine(to: CGPoint(x: 4, y: 7.3))
                    path.move(to: CGPoint(x: 14, y: 2))
                    path.addLine(to: CGPoint(x: 14, y: 7))
                    path.addCurve(to: CGPoint(x: 15, y: 8), control1: CGPoint(x: 14, y: 7.55228), control2: CGPoint(x: 14.4477, y: 8))
                    path.addLine(to: CGPoint(x: 20, y: 8))
                    path.move(to: CGPoint(x: 7.69, y: 16.479))
                    path.addLine(to: CGPoint(x: 8.98, y: 21.359))
                    path.addCurve(to: CGPoint(x: 8.82344, y: 21.8818), control1: CGPoint(x: 9.0359, y: 21.5489), control2: CGPoint(x: 8.97451, y: 21.7539))
                    path.addCurve(to: CGPoint(x: 8.282, y: 21.95), control1: CGPoint(x: 8.67238, y: 22.0097), control2: CGPoint(x: 8.46007, y: 22.0364))
                    path.addLine(to: CGPoint(x: 6.439, y: 21.101))
                    path.addCurve(to: CGPoint(x: 5.56, y: 21.102), control1: CGPoint(x: 6.16155, y: 20.9656), control2: CGPoint(x: 5.83714, y: 20.966))
                    path.addLine(to: CGPoint(x: 3.714, y: 21.952))
                    path.addCurve(to: CGPoint(x: 3.17659, y: 21.8789), control1: CGPoint(x: 3.53605, y: 22.0353), control2: CGPoint(x: 3.3258, y: 22.0067))
                    path.addCurve(to: CGPoint(x: 3.022, y: 21.359), control1: CGPoint(x: 3.02739, y: 21.751), control2: CGPoint(x: 2.96691, y: 21.5476))
                    path.addLine(to: CGPoint(x: 4.312, y: 16.479))
                    path.addEllipse(in: CGRect(x: 3, y: 11, width: 6, height: 6))
                })
            }
        case .itemCryptoPhrase:
            return Path { outline in
                outline.addPath(Self.stroke(width: 1.75) { path in
                    path.move(to: CGPoint(x: 19, y: 7))
                    path.addLine(to: CGPoint(x: 19, y: 4))
                    path.addCurve(to: CGPoint(x: 18, y: 3), control1: CGPoint(x: 19, y: 3.44772), control2: CGPoint(x: 18.5523, y: 3))
                    path.addLine(to: CGPoint(x: 5, y: 3))
                    path.addCurve(to: CGPoint(x: 3, y: 5), control1: CGPoint(x: 3.89543, y: 3), control2: CGPoint(x: 3, y: 3.89543))
                    path.addCurve(to: CGPoint(x: 5, y: 7), control1: CGPoint(x: 3, y: 6.10457), control2: CGPoint(x: 3.89543, y: 7))
                    path.addLine(to: CGPoint(x: 20, y: 7))
                    path.addCurve(to: CGPoint(x: 21, y: 8), control1: CGPoint(x: 20.5523, y: 7), control2: CGPoint(x: 21, y: 7.44772))
                    path.addLine(to: CGPoint(x: 21, y: 12))
                    path.addLine(to: CGPoint(x: 18, y: 12))
                    path.addCurve(to: CGPoint(x: 16, y: 14), control1: CGPoint(x: 16.8954, y: 12), control2: CGPoint(x: 16, y: 12.8954))
                    path.addCurve(to: CGPoint(x: 18, y: 16), control1: CGPoint(x: 16, y: 15.1046), control2: CGPoint(x: 16.8954, y: 16))
                    path.addLine(to: CGPoint(x: 21, y: 16))
                    path.addCurve(to: CGPoint(x: 22, y: 15), control1: CGPoint(x: 21.5523, y: 16), control2: CGPoint(x: 22, y: 15.5523))
                    path.addLine(to: CGPoint(x: 22, y: 13))
                    path.addCurve(to: CGPoint(x: 21, y: 12), control1: CGPoint(x: 22, y: 12.4477), control2: CGPoint(x: 21.5523, y: 12))
                    path.move(to: CGPoint(x: 3, y: 5))
                    path.addLine(to: CGPoint(x: 3, y: 19))
                    path.addCurve(to: CGPoint(x: 5, y: 21), control1: CGPoint(x: 3, y: 20.1046), control2: CGPoint(x: 3.89543, y: 21))
                    path.addLine(to: CGPoint(x: 20, y: 21))
                    path.addCurve(to: CGPoint(x: 21, y: 20), control1: CGPoint(x: 20.5523, y: 21), control2: CGPoint(x: 21, y: 20.5523))
                    path.addLine(to: CGPoint(x: 21, y: 16))
                })
            }
        case .itemCustom:
            return Path { outline in
                outline.addPath(Self.stroke(width: 1.75) { path in
                    path.move(to: CGPoint(x: 16, y: 5))
                    path.addLine(to: CGPoint(x: 3, y: 5))
                    path.move(to: CGPoint(x: 11, y: 12))
                    path.addLine(to: CGPoint(x: 3, y: 12))
                    path.move(to: CGPoint(x: 16, y: 19))
                    path.addLine(to: CGPoint(x: 3, y: 19))
                    path.move(to: CGPoint(x: 18, y: 9))
                    path.addLine(to: CGPoint(x: 18, y: 15))
                    path.move(to: CGPoint(x: 21, y: 12))
                    path.addLine(to: CGPoint(x: 15, y: 12))
                })
            }
        case .itemDatabase:
            return Path { outline in
                outline.addPath(Self.stroke(width: 1.75) { path in
                    path.addEllipse(in: CGRect(x: 3, y: 2, width: 18, height: 6))
                    path.move(to: CGPoint(x: 3, y: 5))
                    path.addLine(to: CGPoint(x: 3, y: 19))
                    path.addCurve(to: CGPoint(x: 12, y: 22), control1: CGPoint(x: 3, y: 20.6569), control2: CGPoint(x: 7.02944, y: 22))
                    path.addCurve(to: CGPoint(x: 21, y: 19), control1: CGPoint(x: 16.9706, y: 22), control2: CGPoint(x: 21, y: 20.6569))
                    path.addLine(to: CGPoint(x: 21, y: 5))
                    path.move(to: CGPoint(x: 3, y: 12))
                    path.addCurve(to: CGPoint(x: 12, y: 15), control1: CGPoint(x: 3, y: 13.6569), control2: CGPoint(x: 7.02944, y: 15))
                    path.addCurve(to: CGPoint(x: 21, y: 12), control1: CGPoint(x: 16.9706, y: 15), control2: CGPoint(x: 21, y: 13.6569))
                })
            }
        case .itemDocument:
            return Path { outline in
                outline.addPath(Self.stroke(width: 1.75) { path in
                    path.move(to: CGPoint(x: 6, y: 22))
                    path.addCurve(to: CGPoint(x: 4, y: 20), control1: CGPoint(x: 4.89543, y: 22), control2: CGPoint(x: 4, y: 21.1046))
                    path.addLine(to: CGPoint(x: 4, y: 4))
                    path.addCurve(to: CGPoint(x: 6, y: 2), control1: CGPoint(x: 4, y: 2.89543), control2: CGPoint(x: 4.89543, y: 2))
                    path.addLine(to: CGPoint(x: 14, y: 2))
                    path.addCurve(to: CGPoint(x: 15.704, y: 2.706), control1: CGPoint(x: 14.6394, y: 1.99896), control2: CGPoint(x: 15.2527, y: 2.25309))
                    path.addLine(to: CGPoint(x: 19.292, y: 6.294))
                    path.addCurve(to: CGPoint(x: 20, y: 8), control1: CGPoint(x: 19.7461, y: 6.74544), control2: CGPoint(x: 20.001, y: 7.35965))
                    path.addLine(to: CGPoint(x: 20, y: 20))
                    path.addCurve(to: CGPoint(x: 18, y: 22), control1: CGPoint(x: 20, y: 21.1046), control2: CGPoint(x: 19.1046, y: 22))
                    path.closeSubpath()
                    path.move(to: CGPoint(x: 14, y: 2))
                    path.addLine(to: CGPoint(x: 14, y: 7))
                    path.addCurve(to: CGPoint(x: 15, y: 8), control1: CGPoint(x: 14, y: 7.55228), control2: CGPoint(x: 14.4477, y: 8))
                    path.addLine(to: CGPoint(x: 20, y: 8))
                    path.move(to: CGPoint(x: 10, y: 9))
                    path.addLine(to: CGPoint(x: 8, y: 9))
                    path.move(to: CGPoint(x: 16, y: 13))
                    path.addLine(to: CGPoint(x: 8, y: 13))
                    path.move(to: CGPoint(x: 16, y: 17))
                    path.addLine(to: CGPoint(x: 8, y: 17))
                })
            }
        case .itemEnv:
            return Path { outline in
                outline.addPath(Self.stroke(width: 1.75) { path in
                    path.move(to: CGPoint(x: 6, y: 22))
                    path.addCurve(to: CGPoint(x: 4, y: 20), control1: CGPoint(x: 4.89543, y: 22), control2: CGPoint(x: 4, y: 21.1046))
                    path.addLine(to: CGPoint(x: 4, y: 4))
                    path.addCurve(to: CGPoint(x: 6, y: 2), control1: CGPoint(x: 4, y: 2.89543), control2: CGPoint(x: 4.89543, y: 2))
                    path.addLine(to: CGPoint(x: 14, y: 2))
                    path.addCurve(to: CGPoint(x: 15.704, y: 2.706), control1: CGPoint(x: 14.6394, y: 1.99896), control2: CGPoint(x: 15.2527, y: 2.25309))
                    path.addLine(to: CGPoint(x: 19.292, y: 6.294))
                    path.addCurve(to: CGPoint(x: 20, y: 8), control1: CGPoint(x: 19.7461, y: 6.74544), control2: CGPoint(x: 20.001, y: 7.35965))
                    path.addLine(to: CGPoint(x: 20, y: 20))
                    path.addCurve(to: CGPoint(x: 18, y: 22), control1: CGPoint(x: 20, y: 21.1046), control2: CGPoint(x: 19.1046, y: 22))
                    path.closeSubpath()
                    path.move(to: CGPoint(x: 14, y: 2))
                    path.addLine(to: CGPoint(x: 14, y: 7))
                    path.addCurve(to: CGPoint(x: 15, y: 8), control1: CGPoint(x: 14, y: 7.55228), control2: CGPoint(x: 14.4477, y: 8))
                    path.addLine(to: CGPoint(x: 20, y: 8))
                    path.move(to: CGPoint(x: 10, y: 12.5))
                    path.addLine(to: CGPoint(x: 8, y: 15))
                    path.addLine(to: CGPoint(x: 10, y: 17.5))
                    path.move(to: CGPoint(x: 14, y: 12.5))
                    path.addLine(to: CGPoint(x: 16, y: 15))
                    path.addLine(to: CGPoint(x: 14, y: 17.5))
                })
            }
        case .itemIdentity:
            return Path { outline in
                outline.addPath(Self.stroke(width: 1.75) { path in
                    path.move(to: CGPoint(x: 13, y: 19))
                    path.addCurve(to: CGPoint(x: 9, y: 15), control1: CGPoint(x: 13, y: 16.7909), control2: CGPoint(x: 11.2091, y: 15))
                    path.addCurve(to: CGPoint(x: 5, y: 19), control1: CGPoint(x: 6.79086, y: 15), control2: CGPoint(x: 5, y: 16.7909))
                    path.move(to: CGPoint(x: 16, y: 10))
                    path.addLine(to: CGPoint(x: 18, y: 10))
                    path.move(to: CGPoint(x: 16, y: 14))
                    path.addLine(to: CGPoint(x: 18, y: 14))
                    path.addEllipse(in: CGRect(x: 6, y: 9, width: 6, height: 6))
                    path.addRoundedRect(in: CGRect(x: 2, y: 5, width: 20, height: 14), cornerSize: CGSize(width: 2, height: 2), style: .circular)
                })
            }
        case .itemLicence:
            return Path { outline in
                outline.addPath(Self.stroke(width: 1.75) { path in
                    path.move(to: CGPoint(x: 15, y: 12))
                    path.addLine(to: CGPoint(x: 10, y: 12))
                    path.move(to: CGPoint(x: 15, y: 8))
                    path.addLine(to: CGPoint(x: 10, y: 8))
                    path.move(to: CGPoint(x: 19, y: 17))
                    path.addLine(to: CGPoint(x: 19, y: 5))
                    path.addCurve(to: CGPoint(x: 17, y: 3), control1: CGPoint(x: 19, y: 3.89543), control2: CGPoint(x: 18.1046, y: 3))
                    path.addLine(to: CGPoint(x: 4, y: 3))
                    path.move(to: CGPoint(x: 8, y: 21))
                    path.addLine(to: CGPoint(x: 20, y: 21))
                    path.addCurve(to: CGPoint(x: 22, y: 19), control1: CGPoint(x: 21.1046, y: 21), control2: CGPoint(x: 22, y: 20.1046))
                    path.addLine(to: CGPoint(x: 22, y: 18))
                    path.addCurve(to: CGPoint(x: 21, y: 17), control1: CGPoint(x: 22, y: 17.4477), control2: CGPoint(x: 21.5523, y: 17))
                    path.addLine(to: CGPoint(x: 11, y: 17))
                    path.addCurve(to: CGPoint(x: 10, y: 18), control1: CGPoint(x: 10.4477, y: 17), control2: CGPoint(x: 10, y: 17.4477))
                    path.addLine(to: CGPoint(x: 10, y: 19))
                    path.addCurve(to: CGPoint(x: 8, y: 21), control1: CGPoint(x: 10, y: 20.1046), control2: CGPoint(x: 9.10457, y: 21))
                    path.addCurve(to: CGPoint(x: 6, y: 19), control1: CGPoint(x: 6.89543, y: 21), control2: CGPoint(x: 6, y: 20.1046))
                    path.addLine(to: CGPoint(x: 6, y: 5))
                    path.addCurve(to: CGPoint(x: 4, y: 3), control1: CGPoint(x: 6, y: 3.89543), control2: CGPoint(x: 5.10457, y: 3))
                    path.addCurve(to: CGPoint(x: 2, y: 5), control1: CGPoint(x: 2.89543, y: 3), control2: CGPoint(x: 2, y: 3.89543))
                    path.addLine(to: CGPoint(x: 2, y: 7))
                    path.addCurve(to: CGPoint(x: 3, y: 8), control1: CGPoint(x: 2, y: 7.55228), control2: CGPoint(x: 2.44772, y: 8))
                    path.addLine(to: CGPoint(x: 6, y: 8))
                })
            }
        case .itemNote:
            return Path { outline in
                outline.addPath(Self.stroke(width: 1.75) { path in
                    path.move(to: CGPoint(x: 21, y: 9))
                    path.addCurve(to: CGPoint(x: 20.294, y: 7.294), control1: CGPoint(x: 21.0016, y: 8.35994), control2: CGPoint(x: 20.7474, y: 7.74577))
                    path.addLine(to: CGPoint(x: 16.706, y: 3.706))
                    path.addCurve(to: CGPoint(x: 15, y: 3), control1: CGPoint(x: 16.2542, y: 3.25259), control2: CGPoint(x: 15.6401, y: 2.99843))
                    path.addLine(to: CGPoint(x: 5, y: 3))
                    path.addCurve(to: CGPoint(x: 3, y: 5), control1: CGPoint(x: 3.89543, y: 3), control2: CGPoint(x: 3, y: 3.89543))
                    path.addLine(to: CGPoint(x: 3, y: 19))
                    path.addCurve(to: CGPoint(x: 5, y: 21), control1: CGPoint(x: 3, y: 20.1046), control2: CGPoint(x: 3.89543, y: 21))
                    path.addLine(to: CGPoint(x: 19, y: 21))
                    path.addCurve(to: CGPoint(x: 21, y: 19), control1: CGPoint(x: 20.1046, y: 21), control2: CGPoint(x: 21, y: 20.1046))
                    path.closeSubpath()
                    path.move(to: CGPoint(x: 15, y: 3))
                    path.addLine(to: CGPoint(x: 15, y: 8))
                    path.addCurve(to: CGPoint(x: 16, y: 9), control1: CGPoint(x: 15, y: 8.55228), control2: CGPoint(x: 15.4477, y: 9))
                    path.addLine(to: CGPoint(x: 21, y: 9))
                })
            }
        case .itemPasskey:
            return Path { outline in
                outline.addPath(Self.stroke(width: 1.75) { path in
                    path.move(to: CGPoint(x: 12.4, y: 2.7))
                    path.addCurve(to: CGPoint(x: 15.8, y: 2.7), control1: CGPoint(x: 13.3589, y: 1.81071), control2: CGPoint(x: 14.8411, y: 1.81071))
                    path.addLine(to: CGPoint(x: 21.3, y: 8.2))
                    path.addCurve(to: CGPoint(x: 21.3, y: 11.6), control1: CGPoint(x: 22.1893, y: 9.15888), control2: CGPoint(x: 22.1893, y: 10.6411))
                    path.addLine(to: CGPoint(x: 17.6, y: 15.3))
                    path.addCurve(to: CGPoint(x: 14.2, y: 15.3), control1: CGPoint(x: 16.6411, y: 16.1893), control2: CGPoint(x: 15.1589, y: 16.1893))
                    path.addLine(to: CGPoint(x: 8.7, y: 9.8))
                    path.addCurve(to: CGPoint(x: 8.7, y: 6.4), control1: CGPoint(x: 7.81071, y: 8.84112), control2: CGPoint(x: 7.81071, y: 7.35888))
                    path.closeSubpath()
                    path.move(to: CGPoint(x: 14, y: 7))
                    path.addLine(to: CGPoint(x: 17, y: 10))
                    path.move(to: CGPoint(x: 9.4, y: 10.6))
                    path.addLine(to: CGPoint(x: 2.586, y: 17.414))
                    path.addCurve(to: CGPoint(x: 2, y: 18.828), control1: CGPoint(x: 2.2109, y: 17.789), control2: CGPoint(x: 2.00011, y: 18.2976))
                    path.addLine(to: CGPoint(x: 2, y: 21))
                    path.addCurve(to: CGPoint(x: 3, y: 22), control1: CGPoint(x: 2, y: 21.5523), control2: CGPoint(x: 2.44772, y: 22))
                    path.addLine(to: CGPoint(x: 6, y: 22))
                    path.addCurve(to: CGPoint(x: 7, y: 21), control1: CGPoint(x: 6.55228, y: 22), control2: CGPoint(x: 7, y: 21.5523))
                    path.addLine(to: CGPoint(x: 7, y: 20))
                    path.addCurve(to: CGPoint(x: 8, y: 19), control1: CGPoint(x: 7, y: 19.4477), control2: CGPoint(x: 7.44772, y: 19))
                    path.addLine(to: CGPoint(x: 9, y: 19))
                    path.addCurve(to: CGPoint(x: 10, y: 18), control1: CGPoint(x: 9.55228, y: 19), control2: CGPoint(x: 10, y: 18.5523))
                    path.addLine(to: CGPoint(x: 10, y: 17))
                    path.addCurve(to: CGPoint(x: 11, y: 16), control1: CGPoint(x: 10, y: 16.4477), control2: CGPoint(x: 10.4477, y: 16))
                    path.addLine(to: CGPoint(x: 11.172, y: 16))
                    path.addCurve(to: CGPoint(x: 12.586, y: 15.414), control1: CGPoint(x: 11.7024, y: 15.9999), control2: CGPoint(x: 12.211, y: 15.7891))
                    path.addLine(to: CGPoint(x: 13.4, y: 14.6))
                })
            }
        case .itemRecoveryCodes:
            return Path { outline in
                outline.addPath(Self.stroke(width: 1.75) { path in
                    path.addEllipse(in: CGRect(x: 2, y: 2, width: 20, height: 20))
                    path.move(to: CGPoint(x: 4.93, y: 4.93))
                    path.addLine(to: CGPoint(x: 9.17, y: 9.17))
                    path.move(to: CGPoint(x: 14.83, y: 9.17))
                    path.addLine(to: CGPoint(x: 19.07, y: 4.93))
                    path.move(to: CGPoint(x: 14.83, y: 14.83))
                    path.addLine(to: CGPoint(x: 19.07, y: 19.07))
                    path.move(to: CGPoint(x: 9.17, y: 14.83))
                    path.addLine(to: CGPoint(x: 4.93, y: 19.07))
                    path.addEllipse(in: CGRect(x: 8, y: 8, width: 8, height: 8))
                })
            }
        case .itemServer:
            return Path { outline in
                outline.addPath(Self.stroke(width: 1.75) { path in
                    path.addRoundedRect(in: CGRect(x: 2, y: 2, width: 20, height: 8), cornerSize: CGSize(width: 2, height: 2), style: .circular)
                    path.addRoundedRect(in: CGRect(x: 2, y: 14, width: 20, height: 8), cornerSize: CGSize(width: 2, height: 2), style: .circular)
                    path.move(to: CGPoint(x: 6, y: 6))
                    path.addLine(to: CGPoint(x: 6.01, y: 6))
                    path.move(to: CGPoint(x: 6, y: 18))
                    path.addLine(to: CGPoint(x: 6.01, y: 18))
                })
            }
        case .itemSshKey:
            return Path { outline in
                outline.addPath(Self.stroke(width: 1.75) { path in
                    path.move(to: CGPoint(x: 7, y: 11))
                    path.addLine(to: CGPoint(x: 9, y: 9))
                    path.addLine(to: CGPoint(x: 7, y: 7))
                    path.move(to: CGPoint(x: 11, y: 13))
                    path.addLine(to: CGPoint(x: 15, y: 13))
                    path.addRoundedRect(in: CGRect(x: 3, y: 3, width: 18, height: 18), cornerSize: CGSize(width: 2, height: 2), style: .circular)
                })
            }
        case .itemWifi:
            return Path { outline in
                outline.addPath(Self.stroke(width: 1.75) { path in
                    path.move(to: CGPoint(x: 12, y: 20))
                    path.addLine(to: CGPoint(x: 12.01, y: 20))
                    path.move(to: CGPoint(x: 2, y: 8.82))
                    path.addCurve(to: CGPoint(x: 22, y: 8.82), control1: CGPoint(x: 7.69401, y: 3.72712), control2: CGPoint(x: 16.306, y: 3.72712))
                    path.move(to: CGPoint(x: 5, y: 12.859))
                    path.addCurve(to: CGPoint(x: 19, y: 12.859), control1: CGPoint(x: 8.88844, y: 9.04757), control2: CGPoint(x: 15.1116, y: 9.04757))
                    path.move(to: CGPoint(x: 8.5, y: 16.429))
                    path.addCurve(to: CGPoint(x: 15.5, y: 16.429), control1: CGPoint(x: 10.4442, y: 14.5233), control2: CGPoint(x: 13.5558, y: 14.5233))
                })
            }
        }
    }

    private static func stroke(width: CGFloat, draw: (inout Path) -> Void) -> Path {
        var path = Path()
        draw(&path)
        return path.strokedPath(StrokeStyle(lineWidth: width, lineCap: .round, lineJoin: .round))
    }
}
