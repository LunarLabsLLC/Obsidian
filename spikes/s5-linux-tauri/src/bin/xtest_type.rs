use x11rb::connection::Connection;
use x11rb::protocol::xproto::ConnectionExt;
use x11rb::protocol::xtest::ConnectionExt as XTest;
use x11rb::wrapper::ConnectionExt as _;

const RETURN: u32 = 0xff0d;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let text = std::env::args().nth(1).ok_or("usage: xtest_type <text>")?;
    let (conn, screen) = x11rb::connect(None)?;
    let root = conn.setup().roots[screen].root;
    let min = conn.setup().min_keycode;
    let max = conn.setup().max_keycode;
    let map = conn.get_keyboard_mapping(min, max - min + 1)?.reply()?;
    let per = map.keysyms_per_keycode as usize;
    let keysyms = text.chars().map(|c| c as u32).chain([RETURN]);
    for sym in keysyms {
        let code = map
            .keysyms
            .chunks(per)
            .position(|c| c.first() == Some(&sym))
            .map(|i| min + i as u8)
            .ok_or("keysym not on an unshifted key")?;
        conn.xtest_fake_input(2, code, 0, root, 0, 0, 0)?;
        conn.xtest_fake_input(3, code, 0, root, 0, 0, 0)?;
        conn.sync()?;
    }
    println!("xtest typed {} keys plus Return", text.chars().count());
    Ok(())
}
