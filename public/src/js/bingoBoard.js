// Ludra's bingo board: a fixed 6x6 pad on the main meter. The server sends the
// safe tile as a cell index (row-major, north first) and the local player's
// world position; the pad itself is drawn once and only classes and the dot
// move after that.
//
// Tile centres: the north-west cell at (-1500, -21950), then 600 units per
// cell. North is -y, so row 0 is the top of the board.
const BINGO_ORIGIN_X = -1500;
const BINGO_ORIGIN_Y = -21950;
const BINGO_STEP = 600;
const BINGO_COLS = 6;
const BINGO_ROWS = 6;

const createBingoBoard = ({ root }) => {
  if (!root) return null;

  const board = document.createElement("div");
  board.className = "bingoBoard";

  const cells = [];
  for (let i = 0; i < BINGO_COLS * BINGO_ROWS; i += 1) {
    const cell = document.createElement("div");
    cell.className = "bingoCell";
    board.appendChild(cell);
    cells.push(cell);
  }

  const dot = document.createElement("div");
  dot.className = "bingoDot";
  dot.hidden = true;
  board.appendChild(dot);
  root.appendChild(board);

  let safeCell = -1;

  // A world point as a percentage of the whole pad. Clamped to its edge: a
  // player who stepped off the pad still shows which way they left.
  const percent = (value, origin) => {
    const fraction = (value - origin) / BINGO_STEP;
    return Math.max(0, Math.min(100, ((fraction + 0.5) / BINGO_COLS) * 100));
  };

  const update = (bingo) => {
    const safe = Number(bingo?.safe);
    const nextSafe = Number.isInteger(safe) && safe >= 0 && safe < cells.length ? safe : -1;
    if (nextSafe !== safeCell) {
      if (safeCell >= 0) cells[safeCell].classList.remove("isSafe");
      if (nextSafe >= 0) cells[nextSafe].classList.add("isSafe");
      safeCell = nextSafe;
    }

    const local = bingo?.local;
    const hasLocal = Number.isFinite(Number(local?.x)) && Number.isFinite(Number(local?.y));
    dot.hidden = !hasLocal;
    if (hasLocal) {
      dot.style.left = `${percent(Number(local.x), BINGO_ORIGIN_X)}%`;
      dot.style.top = `${percent(Number(local.y), BINGO_ORIGIN_Y)}%`;
    }
  };

  return { update };
};
