import type { Board, Candidate, Part } from "./model";

type Guide = { overview: string; roles: Record<string, string> };

const guides: Record<string, Guide> = {
  "Motor Controller": {
    overview: "This board controls a motor. The microcontroller sends timed pulses to two driver chips. They switch power from J1 to the motor at J2. Changing how long each pulse stays on adjusts the power delivered to the motor.",
    roles: {
      J1: "Power enters the board here. J1 connects the external supply and provides the ground return.",
      U1: "The microcontroller runs the motor control program. It sends pulses to U2 and U3 to control how much power reaches the motor.",
      U2: "This driver takes the PWM_A control pulses from U1 and switches power to the motor through OUT_A on J2.",
      U3: "This driver takes the PWM_B control pulses from U1 and switches power to the motor through OUT_B on J2.",
      J2: "The motor plugs in here. J2 carries the two driver outputs and the sensing lines that run back to U1.",
      C1: "This capacitor stores charge near the power input. It helps steady the supply voltage when the motor drivers switch.",
      C2: "This capacitor helps smooth brief changes in the power supply as the motor draws current.",
      R1: "This resistor helps set the voltage on U1’s enable line. That signal determines whether the controller is active.",
      R2: "This resistor helps keep the reset signal at a defined voltage so electrical noise is less likely to restart U1.",
      Y1: "The crystal provides a steady timing reference for U1. The controller uses that timing to generate consistent motor drive pulses.",
      D1: "This LED lights when U1 drives the STAT_A line. It gives a visible indication of the first status signal.",
      D2: "This LED shows the state of U1’s STAT_B output. The controller program determines what its light pattern means.",
    },
  },
  "Air Sensor": {
    overview: "This board collects air measurements. The microcontroller reads the sensor over two wires, one for timing and one for data. USB supplies power and provides a way to send readings to a computer.",
    roles: {
      J1: "The USB connector supplies power and carries data between the computer and U1 on the D+ and D− lines.",
      U1: "The microcontroller requests readings from S1, processes them and can send the results to a computer over USB.",
      S1: "This sensor turns a property of the surrounding air into a digital reading. The sample leaves the specific measurement unspecified.",
      R1: "R1 limits current in the supply path near D1. The sample omits its resistance, so the exact current is unknown.",
      D1: "This LED gives a visible indication that power is present on the supply line.",
      C1: "This capacitor helps smooth brief voltage changes near the USB power input.",
      C2: "This capacitor helps keep the supply near the sensor steady, reducing noise that could affect readings.",
    },
  },
  "Power Module": {
    overview: "This board converts input power at J1 into a regulated output at J2. U1 switches current through the inductor. R1 feeds information about the output voltage back to U1 so it can adjust the switching as the load changes.",
    roles: {
      J1: "J1 carries input voltage and ground to the regulator circuit.",
      U1: "The regulator switches current through L1. It uses feedback from R1 to adjust the switching and keep the output voltage steady.",
      L1: "The inductor stores energy in a magnetic field and releases it between switching pulses. That smooths the current delivered to J2.",
      J2: "This connector delivers regulated power to the device being supplied. The feedback line also samples the voltage here.",
      C1: "This input capacitor supplies short bursts of current when U1 switches on, helping limit dips in the incoming voltage.",
      C2: "This capacitor helps filter rapid voltage changes. The sample shows its ground connection but leaves the other terminal unspecified.",
      R1: "This feedback resistor helps U1 sense the voltage at J2. U1 uses that signal to correct changes in the output voltage.",
    },
  },
};

const functions = new Map(Object.entries({
  resistor: "A resistor limits current or helps set a voltage in a circuit.",
  capacitor: "A capacitor stores charge and can smooth short voltage changes.",
  inductor: "An inductor stores energy in a magnetic field and resists sudden changes in current.",
  mcu: "A microcontroller runs a program that reads inputs and controls outputs.",
  led: "An LED emits light when current flows through it in the forward direction.",
  driver: "A driver converts a control signal into the current or voltage a load needs.",
  regulator: "A regulator keeps a supply voltage steady as conditions change.",
  sensor: "A sensor converts a physical measurement into an electrical signal.",
  crystal: "A crystal provides a stable timing reference for electronic circuits.",
  diode: "A diode conducts current primarily in one direction.",
  connector: "A connector carries power or signals between the board and an external device.",
  usb: "A USB connection can carry power and data between devices.",
  transistor: "A transistor can switch or amplify an electrical signal.",
}));

export function explain(board: Board, layout: Candidate, sample: boolean, part?: Part) {
  const real = sample ? realBoards[board.name] : undefined;
  if (real) return part ? real.roles[part.id] ?? realRole(layout, part) : real.overview;
  const guide = sample ? guides[board.name] : undefined;
  if (part) {
    return guide?.roles[part.id] ?? functions.get(part.type.toLowerCase()) ??
      `The design identifies ${part.id} as “${part.type}”. Its specific function is unknown from the supplied layout. A schematic or part number would help identify it.`;
  }
  if (guide) return guide.overview;
  const nets = new Set(layout.traces.map(trace => trace.net));
  return `A printed circuit board (PCB) holds components in place and uses copper paths to carry power and signals between them. ${board.name} shows ${layout.components.length} components and ${nets.size} named electrical networks. Select a part to learn what its type typically does.`;
}

const realBoards: Record<string, Guide> = {
  "4-port USB hub": {
    overview: "This hub lets four USB devices share one computer connection. U2 handles data between the USB-B input and the four USB-A ports. A separate power switch controls the supply to the devices.",
    roles: {
      U2: "The GL850G hub controller manages the four downstream USB ports and relays data to and from the host.",
      U5: "This power switch controls the supply to the downstream ports and limits excess current.",
      P5: "This USB-B connector links the hub to the host computer.",
      P6: "The DC socket accepts an external supply for the hub.",
      D1: "This diode isolates the external supply from the shared power rail.",
      D2: "This diode helps prevent current from flowing back into the host’s USB supply.",
      Y1: "The 12 MHz crystal provides the timing reference for the USB controller.",
    },
  },
  "I²C servo controller": {
    overview: "A host sends commands over the I²C bus. U1 turns them into 16 independently timed pulse signals for servo motors. Each three-pin header carries a signal, power and ground.",
    roles: {
      U1: "The PCA9685 generates 16 pulse outputs. The width of each pulse can command the position of a connected servo.",
      P1: "These jumper pins set the I²C address so multiple controllers can share a bus.",
      P2: "This terminal carries the 5 V supply and ground for the servos.",
      P3: "This header links the host to the clock, data, output enable and power lines.",
      R7: "This pull-up resistor holds the I²C clock high when the bus is idle.",
      R9: "This pull-up resistor holds the I²C data line high when no device drives it low.",
      R8: "This resistor pulls the output enable line low by default.",
      D2: "This LED indicates power on the logic supply.",
      D5: "This LED indicates power on the servo supply.",
    },
  },
  "Solar charge controller": {
    overview: "This board manages energy from a solar panel for a 6 V battery. A switching circuit transfers power, while two current monitors report the charging and load currents to an external controller.",
    roles: {
      J1: "This connector carries the solar panel input and ground.",
      J2: "This connector links the battery to the fused power path.",
      J3: "This header brings the current and voltage measurements out to the controller.",
      J4: "This header carries the control signals for switching, panel enable and load enable.",
      VR1: "The regulator provides a steady supply for the monitoring circuitry.",
      U1: "This amplifier measures the voltage across R1 to sense converter current.",
      U2: "This amplifier measures the voltage across R9 to sense load current.",
      R1: "This low resistance produces a small voltage proportional to the converter current.",
      R9: "This low resistance lets U2 measure the current drawn by the load.",
      L1: "The inductor stores energy during switching and smooths the charging current.",
      F1: "The fuse interrupts the battery path if excessive current flows.",
      CR4: "This diode suppresses brief voltage spikes at the panel input.",
    },
  },
  "59% keyboard": {
    overview: "The controller scans rows and columns to find pressed keys, then reports them to a computer over USB. Each switch has a diode to prevent false key detections when several keys are pressed together.",
    roles: {
      IC1: "The ATmega32U4 scans the key matrix and sends key events over USB. Its angled package is shown as a rectangular envelope.",
      X1: "This crystal supplies a stable clock for the controller and USB communication.",
      L1: "The red, green and blue channels of this indicator can combine to display different colors.",
      J1: "The Mini USB connector carries keyboard data and power.",
      S1: "This pushbutton momentarily closes its contacts when pressed.",
    },
  },
};

function realRole(layout: Candidate, part: Part) {
  const nets = layout.traces.filter(t => t.owners?.includes(part.id)).map(t => t.net);
  const lines = [...new Set(nets)].slice(0, 4);
  const details = lines.length ? " Routed signals include " + lines.join(", ") + "." : "";
  const roles: Record<string, string> = {
    C: "This capacitor stores charge and helps filter voltage changes.",
    D: "This diode lets current flow in one direction through the key matrix, reducing phantom key presses.",
    CR: "This diode steers current through the converter or its control circuit.",
    S: "Pressing this key closes a switch in the keyboard matrix.",
    SJ: "This solder jumper selects a supply path for an output.",
    Q: "This transistor switches current in the power or control circuit.",
    H: "This mounting hole secures the PCB to a support or enclosure.",
    J: "This header delivers power and ground to an external load.",
    TP: "This test point provides access to a signal for measurement.",
    L: "This ferrite bead suppresses high-frequency noise on a connection.",
    P: part.type === "USB_A" ? "This downstream USB port connects a peripheral to the hub." :
      part.type === "Connector 1×3" ? "This header connects one servo to its pulse signal, supply and ground." :
      "This pad provides a contact for testing, programming or grounding.",
    R: part.type === "220" ? "This series resistor limits current on a servo control line." :
      "This resistor limits current or sets a voltage in the circuit.",
  };
  const prefix = part.id.match(/^[A-Z]+/)?.[0] ?? "";
  return (roles[prefix] ?? "The layout identifies this part by its footprint and value.") + details;
}
