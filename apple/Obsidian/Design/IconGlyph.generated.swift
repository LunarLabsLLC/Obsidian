import SwiftUI

enum IconGlyph: String {
    case chevronLeft = "chevron.left"
    case chevronRight = "chevron.right"
    case actionReveal = "action.reveal"
    case actionConceal = "action.conceal"
    case actionCopy = "action.copy"
    case actionAdd = "action.add"
    case actionLock = "action.lock"
    case actionClose = "action.close"
    case actionSettings = "action.settings"
    case statusInfo = "status.info"
    case statusWarning = "status.warning"
    case statusDanger = "status.danger"
    case fieldEmail = "field.email"
    case fieldPassword = "field.password"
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
