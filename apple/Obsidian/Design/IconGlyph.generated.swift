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

    static let grid: CGFloat = 24

    var outline: Path {
        switch self {
        case .chevronLeft:
            return Path { outline in
                outline.addPath(Self.stroke(width: 1.5) { path in
                    path.move(to: CGPoint(x: 14.9998, y: 19.9201))
                    path.addLine(to: CGPoint(x: 8.47984, y: 13.4001))
                    path.addCurve(to: CGPoint(x: 8.47984, y: 10.6001), control1: CGPoint(x: 7.70984, y: 12.6301), control2: CGPoint(x: 7.70984, y: 11.3701))
                    path.addLine(to: CGPoint(x: 14.9998, y: 4.08008))
                })
            }
        case .chevronRight:
            return Path { outline in
                outline.addPath(Self.stroke(width: 1.5) { path in
                    path.move(to: CGPoint(x: 8.90991, y: 19.9201))
                    path.addLine(to: CGPoint(x: 15.4299, y: 13.4001))
                    path.addCurve(to: CGPoint(x: 15.4299, y: 10.6001), control1: CGPoint(x: 16.1999, y: 12.6301), control2: CGPoint(x: 16.1999, y: 11.3701))
                    path.addLine(to: CGPoint(x: 8.90991, y: 4.08008))
                })
            }
        case .actionReveal:
            return Path { outline in
                outline.addPath(Self.stroke(width: 1.5) { path in
                    path.move(to: CGPoint(x: 15.58, y: 11.9999))
                    path.addCurve(to: CGPoint(x: 12, y: 15.5799), control1: CGPoint(x: 15.58, y: 13.9799), control2: CGPoint(x: 13.98, y: 15.5799))
                    path.addCurve(to: CGPoint(x: 8.42004, y: 11.9999), control1: CGPoint(x: 10.02, y: 15.5799), control2: CGPoint(x: 8.42004, y: 13.9799))
                    path.addCurve(to: CGPoint(x: 12, y: 8.41992), control1: CGPoint(x: 8.42004, y: 10.0199), control2: CGPoint(x: 10.02, y: 8.41992))
                    path.addCurve(to: CGPoint(x: 15.58, y: 11.9999), control1: CGPoint(x: 13.98, y: 8.41992), control2: CGPoint(x: 15.58, y: 10.0199))
                    path.closeSubpath()
                    path.move(to: CGPoint(x: 12, y: 20.2707))
                    path.addCurve(to: CGPoint(x: 21.11, y: 14.5907), control1: CGPoint(x: 15.53, y: 20.2707), control2: CGPoint(x: 18.82, y: 18.1907))
                    path.addCurve(to: CGPoint(x: 21.11, y: 9.4007), control1: CGPoint(x: 22.01, y: 13.1807), control2: CGPoint(x: 22.01, y: 10.8107))
                    path.addCurve(to: CGPoint(x: 12, y: 3.7207), control1: CGPoint(x: 18.82, y: 5.8007), control2: CGPoint(x: 15.53, y: 3.7207))
                    path.addCurve(to: CGPoint(x: 2.88997, y: 9.4007), control1: CGPoint(x: 8.46997, y: 3.7207), control2: CGPoint(x: 5.17997, y: 5.8007))
                    path.addCurve(to: CGPoint(x: 2.88997, y: 14.5907), control1: CGPoint(x: 1.98997, y: 10.8107), control2: CGPoint(x: 1.98997, y: 13.1807))
                    path.addCurve(to: CGPoint(x: 12, y: 20.2707), control1: CGPoint(x: 5.17997, y: 18.1907), control2: CGPoint(x: 8.46997, y: 20.2707))
                    path.closeSubpath()
                })
            }
        case .actionConceal:
            return Path { outline in
                outline.addPath(Self.stroke(width: 1.5) { path in
                    path.move(to: CGPoint(x: 14.53, y: 9.46992))
                    path.addLine(to: CGPoint(x: 9.47004, y: 14.5299))
                    path.addCurve(to: CGPoint(x: 8.42004, y: 11.9999), control1: CGPoint(x: 8.82004, y: 13.8799), control2: CGPoint(x: 8.42004, y: 12.9899))
                    path.addCurve(to: CGPoint(x: 12, y: 8.41992), control1: CGPoint(x: 8.42004, y: 10.0199), control2: CGPoint(x: 10.02, y: 8.41992))
                    path.addCurve(to: CGPoint(x: 14.53, y: 9.46992), control1: CGPoint(x: 12.99, y: 8.41992), control2: CGPoint(x: 13.88, y: 8.81992))
                    path.closeSubpath()
                    path.move(to: CGPoint(x: 17.82, y: 5.77047))
                    path.addCurve(to: CGPoint(x: 12, y: 3.73047), control1: CGPoint(x: 16.07, y: 4.45047), control2: CGPoint(x: 14.07, y: 3.73047))
                    path.addCurve(to: CGPoint(x: 2.88997, y: 9.41047), control1: CGPoint(x: 8.46997, y: 3.73047), control2: CGPoint(x: 5.17997, y: 5.81047))
                    path.addCurve(to: CGPoint(x: 2.88997, y: 14.6005), control1: CGPoint(x: 1.98997, y: 10.8205), control2: CGPoint(x: 1.98997, y: 13.1905))
                    path.addCurve(to: CGPoint(x: 5.59997, y: 17.7705), control1: CGPoint(x: 3.67997, y: 15.8405), control2: CGPoint(x: 4.59997, y: 16.9105))
                    path.move(to: CGPoint(x: 8.42004, y: 19.5297))
                    path.addCurve(to: CGPoint(x: 12, y: 20.2697), control1: CGPoint(x: 9.56004, y: 20.0097), control2: CGPoint(x: 10.77, y: 20.2697))
                    path.addCurve(to: CGPoint(x: 21.11, y: 14.5897), control1: CGPoint(x: 15.53, y: 20.2697), control2: CGPoint(x: 18.82, y: 18.1897))
                    path.addCurve(to: CGPoint(x: 21.11, y: 9.39969), control1: CGPoint(x: 22.01, y: 13.1797), control2: CGPoint(x: 22.01, y: 10.8097))
                    path.addCurve(to: CGPoint(x: 20.05, y: 7.92969), control1: CGPoint(x: 20.78, y: 8.87969), control2: CGPoint(x: 20.42, y: 8.38969))
                    path.move(to: CGPoint(x: 15.5099, y: 12.6992))
                    path.addCurve(to: CGPoint(x: 12.6899, y: 15.5192), control1: CGPoint(x: 15.2499, y: 14.1092), control2: CGPoint(x: 14.0999, y: 15.2592))
                    path.move(to: CGPoint(x: 9.47, y: 14.5293))
                    path.addLine(to: CGPoint(x: 2, y: 21.9993))
                    path.move(to: CGPoint(x: 22, y: 2))
                    path.addLine(to: CGPoint(x: 14.53, y: 9.47))
                })
            }
        case .actionCopy:
            return Path { outline in
                outline.addPath(Self.stroke(width: 1.5) { path in
                    path.move(to: CGPoint(x: 16, y: 12.9))
                    path.addLine(to: CGPoint(x: 16, y: 17.1))
                    path.addCurve(to: CGPoint(x: 11.1, y: 22), control1: CGPoint(x: 16, y: 20.6), control2: CGPoint(x: 14.6, y: 22))
                    path.addLine(to: CGPoint(x: 6.9, y: 22))
                    path.addCurve(to: CGPoint(x: 2, y: 17.1), control1: CGPoint(x: 3.4, y: 22), control2: CGPoint(x: 2, y: 20.6))
                    path.addLine(to: CGPoint(x: 2, y: 12.9))
                    path.addCurve(to: CGPoint(x: 6.9, y: 8), control1: CGPoint(x: 2, y: 9.4), control2: CGPoint(x: 3.4, y: 8))
                    path.addLine(to: CGPoint(x: 11.1, y: 8))
                    path.addCurve(to: CGPoint(x: 16, y: 12.9), control1: CGPoint(x: 14.6, y: 8), control2: CGPoint(x: 16, y: 9.4))
                    path.closeSubpath()
                    path.move(to: CGPoint(x: 22, y: 6.9))
                    path.addLine(to: CGPoint(x: 22, y: 11.1))
                    path.addCurve(to: CGPoint(x: 17.1, y: 16), control1: CGPoint(x: 22, y: 14.6), control2: CGPoint(x: 20.6, y: 16))
                    path.addLine(to: CGPoint(x: 16, y: 16))
                    path.addLine(to: CGPoint(x: 16, y: 12.9))
                    path.addCurve(to: CGPoint(x: 11.1, y: 8), control1: CGPoint(x: 16, y: 9.4), control2: CGPoint(x: 14.6, y: 8))
                    path.addLine(to: CGPoint(x: 8, y: 8))
                    path.addLine(to: CGPoint(x: 8, y: 6.9))
                    path.addCurve(to: CGPoint(x: 12.9, y: 2), control1: CGPoint(x: 8, y: 3.4), control2: CGPoint(x: 9.4, y: 2))
                    path.addLine(to: CGPoint(x: 17.1, y: 2))
                    path.addCurve(to: CGPoint(x: 22, y: 6.9), control1: CGPoint(x: 20.6, y: 2), control2: CGPoint(x: 22, y: 3.4))
                    path.closeSubpath()
                })
            }
        case .actionAdd:
            return Path { outline in
                outline.addPath(Self.stroke(width: 1.5) { path in
                    path.move(to: CGPoint(x: 6, y: 12))
                    path.addLine(to: CGPoint(x: 18, y: 12))
                    path.move(to: CGPoint(x: 12, y: 18))
                    path.addLine(to: CGPoint(x: 12, y: 6))
                })
            }
        case .actionLock:
            return Path { outline in
                outline.addPath(Self.stroke(width: 1.5) { path in
                    path.move(to: CGPoint(x: 6, y: 10))
                    path.addLine(to: CGPoint(x: 6, y: 8))
                    path.addCurve(to: CGPoint(x: 12, y: 2), control1: CGPoint(x: 6, y: 4.69), control2: CGPoint(x: 7, y: 2))
                    path.addCurve(to: CGPoint(x: 18, y: 8), control1: CGPoint(x: 17, y: 2), control2: CGPoint(x: 18, y: 4.69))
                    path.addLine(to: CGPoint(x: 18, y: 10))
                    path.move(to: CGPoint(x: 17, y: 22))
                    path.addLine(to: CGPoint(x: 7, y: 22))
                    path.addCurve(to: CGPoint(x: 2, y: 17), control1: CGPoint(x: 3, y: 22), control2: CGPoint(x: 2, y: 21))
                    path.addLine(to: CGPoint(x: 2, y: 15))
                    path.addCurve(to: CGPoint(x: 7, y: 10), control1: CGPoint(x: 2, y: 11), control2: CGPoint(x: 3, y: 10))
                    path.addLine(to: CGPoint(x: 17, y: 10))
                    path.addCurve(to: CGPoint(x: 22, y: 15), control1: CGPoint(x: 21, y: 10), control2: CGPoint(x: 22, y: 11))
                    path.addLine(to: CGPoint(x: 22, y: 17))
                    path.addCurve(to: CGPoint(x: 17, y: 22), control1: CGPoint(x: 22, y: 21), control2: CGPoint(x: 21, y: 22))
                    path.closeSubpath()
                })
                outline.addPath(Self.stroke(width: 2) { path in
                    path.move(to: CGPoint(x: 15.9965, y: 16))
                    path.addLine(to: CGPoint(x: 16.0054, y: 16))
                    path.move(to: CGPoint(x: 11.9955, y: 16))
                    path.addLine(to: CGPoint(x: 12.0045, y: 16))
                    path.move(to: CGPoint(x: 7.99451, y: 16))
                    path.addLine(to: CGPoint(x: 8.00349, y: 16))
                })
            }
        case .actionClose:
            return Path { outline in
                outline.addPath(Self.stroke(width: 1.5) { path in
                    path.move(to: CGPoint(x: 18, y: 6))
                    path.addLine(to: CGPoint(x: 6, y: 18))
                    path.move(to: CGPoint(x: 6, y: 6))
                    path.addLine(to: CGPoint(x: 18, y: 18))
                })
            }
        case .actionSettings:
            return Path { outline in
                outline.addPath(Self.stroke(width: 1.5) { path in
                    path.move(to: CGPoint(x: 3, y: 9.10937))
                    path.addLine(to: CGPoint(x: 3, y: 14.8794))
                    path.addCurve(to: CGPoint(x: 5, y: 18.3494), control1: CGPoint(x: 3, y: 16.9994), control2: CGPoint(x: 3, y: 16.9994))
                    path.addLine(to: CGPoint(x: 10.5, y: 21.5294))
                    path.addCurve(to: CGPoint(x: 13.5, y: 21.5294), control1: CGPoint(x: 11.33, y: 22.0094), control2: CGPoint(x: 12.68, y: 22.0094))
                    path.addLine(to: CGPoint(x: 19, y: 18.3494))
                    path.addCurve(to: CGPoint(x: 21, y: 14.8894), control1: CGPoint(x: 21, y: 16.9994), control2: CGPoint(x: 21, y: 16.9994))
                    path.addLine(to: CGPoint(x: 21, y: 9.10937))
                    path.addCurve(to: CGPoint(x: 19, y: 5.64937), control1: CGPoint(x: 21, y: 6.99937), control2: CGPoint(x: 21, y: 6.99937))
                    path.addLine(to: CGPoint(x: 13.5, y: 2.46937))
                    path.addCurve(to: CGPoint(x: 10.5, y: 2.46937), control1: CGPoint(x: 12.68, y: 1.98937), control2: CGPoint(x: 11.33, y: 1.98937))
                    path.addLine(to: CGPoint(x: 5, y: 5.64937))
                    path.addCurve(to: CGPoint(x: 3, y: 9.10937), control1: CGPoint(x: 3, y: 6.99937), control2: CGPoint(x: 3, y: 6.99937))
                    path.closeSubpath()
                    path.move(to: CGPoint(x: 12, y: 15))
                    path.addCurve(to: CGPoint(x: 15, y: 12), control1: CGPoint(x: 13.6569, y: 15), control2: CGPoint(x: 15, y: 13.6569))
                    path.addCurve(to: CGPoint(x: 12, y: 9), control1: CGPoint(x: 15, y: 10.3431), control2: CGPoint(x: 13.6569, y: 9))
                    path.addCurve(to: CGPoint(x: 9, y: 12), control1: CGPoint(x: 10.3431, y: 9), control2: CGPoint(x: 9, y: 10.3431))
                    path.addCurve(to: CGPoint(x: 12, y: 15), control1: CGPoint(x: 9, y: 13.6569), control2: CGPoint(x: 10.3431, y: 15))
                    path.closeSubpath()
                })
            }
        case .statusInfo:
            return Path { outline in
                outline.addPath(Self.stroke(width: 1.5) { path in
                    path.addRoundedRect(in: CGRect(x: 3, y: 3, width: 18, height: 18), cornerSize: CGSize(width: 2, height: 2), style: .circular)
                    path.move(to: CGPoint(x: 12, y: 16))
                    path.addLine(to: CGPoint(x: 12, y: 12))
                    path.move(to: CGPoint(x: 12, y: 8))
                    path.addLine(to: CGPoint(x: 12.01, y: 8))
                })
            }
        case .statusWarning:
            return Path { outline in
                outline.addPath(Self.stroke(width: 1.5) { path in
                    path.move(to: CGPoint(x: 12, y: 9))
                    path.addLine(to: CGPoint(x: 12, y: 14))
                    path.move(to: CGPoint(x: 12.0001, y: 21.4093))
                    path.addLine(to: CGPoint(x: 5.94005, y: 21.4093))
                    path.addCurve(to: CGPoint(x: 2.70005, y: 15.8993), control1: CGPoint(x: 2.47005, y: 21.4093), control2: CGPoint(x: 1.02005, y: 18.9293))
                    path.addLine(to: CGPoint(x: 5.82006, y: 10.2793))
                    path.addLine(to: CGPoint(x: 8.76006, y: 4.9993))
                    path.addCurve(to: CGPoint(x: 15.2401, y: 4.9993), control1: CGPoint(x: 10.5401, y: 1.7893), control2: CGPoint(x: 13.4601, y: 1.7893))
                    path.addLine(to: CGPoint(x: 18.1801, y: 10.2893))
                    path.addLine(to: CGPoint(x: 21.3001, y: 15.9093))
                    path.addCurve(to: CGPoint(x: 18.0601, y: 21.4193), control1: CGPoint(x: 22.9801, y: 18.9393), control2: CGPoint(x: 21.5201, y: 21.4193))
                    path.addLine(to: CGPoint(x: 12.0001, y: 21.4193))
                    path.addLine(to: CGPoint(x: 12.0001, y: 21.4093))
                    path.closeSubpath()
                })
                outline.addPath(Self.stroke(width: 2) { path in
                    path.move(to: CGPoint(x: 11.9945, y: 17))
                    path.addLine(to: CGPoint(x: 12.0035, y: 17))
                })
            }
        case .statusDanger:
            return Path { outline in
                outline.addPath(Self.stroke(width: 1.5) { path in
                    path.move(to: CGPoint(x: 14.9, y: 2))
                    path.addLine(to: CGPoint(x: 9.10001, y: 2))
                    path.addCurve(to: CGPoint(x: 6.98, y: 2.88), control1: CGPoint(x: 8.42001, y: 2), control2: CGPoint(x: 7.46, y: 2.4))
                    path.addLine(to: CGPoint(x: 2.88, y: 6.98001))
                    path.addCurve(to: CGPoint(x: 2, y: 9.10001), control1: CGPoint(x: 2.4, y: 7.46001), control2: CGPoint(x: 2, y: 8.42001))
                    path.addLine(to: CGPoint(x: 2, y: 14.9))
                    path.addCurve(to: CGPoint(x: 2.88, y: 17.02), control1: CGPoint(x: 2, y: 15.58), control2: CGPoint(x: 2.4, y: 16.54))
                    path.addLine(to: CGPoint(x: 6.98, y: 21.12))
                    path.addCurve(to: CGPoint(x: 9.10001, y: 22), control1: CGPoint(x: 7.46, y: 21.6), control2: CGPoint(x: 8.42001, y: 22))
                    path.addLine(to: CGPoint(x: 14.9, y: 22))
                    path.addCurve(to: CGPoint(x: 17.02, y: 21.12), control1: CGPoint(x: 15.58, y: 22), control2: CGPoint(x: 16.54, y: 21.6))
                    path.addLine(to: CGPoint(x: 21.12, y: 17.02))
                    path.addCurve(to: CGPoint(x: 22, y: 14.9), control1: CGPoint(x: 21.6, y: 16.54), control2: CGPoint(x: 22, y: 15.58))
                    path.addLine(to: CGPoint(x: 22, y: 9.10001))
                    path.addCurve(to: CGPoint(x: 21.12, y: 6.98001), control1: CGPoint(x: 22, y: 8.42001), control2: CGPoint(x: 21.6, y: 7.46001))
                    path.addLine(to: CGPoint(x: 17.02, y: 2.88))
                    path.addCurve(to: CGPoint(x: 14.9, y: 2), control1: CGPoint(x: 16.54, y: 2.4), control2: CGPoint(x: 15.58, y: 2))
                    path.closeSubpath()
                    path.move(to: CGPoint(x: 8.5, y: 15.5))
                    path.addLine(to: CGPoint(x: 15.5, y: 8.5))
                    path.move(to: CGPoint(x: 15.5, y: 15.5))
                    path.addLine(to: CGPoint(x: 8.5, y: 8.5))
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
