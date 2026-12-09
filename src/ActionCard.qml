import QtQuick
import QtQuick.Controls
import QtQuick.Layouts

// One thing the window can do for the selected package, with its key. When it
// can't, it stays in place, dimmed, and says why, rather than disappearing.
Rectangle {
    id: card
    property string key
    property string title
    property string detail
    property bool available: false
    property bool highlighted: available   // shown in its colour though there's nothing to run
    property string command                // shown under the detail, when there is one
    property color tone: theme.good
    signal activated()

    implicitHeight: content.implicitHeight + 20
    radius: theme.radius
    color: available ? Qt.rgba(tone.r, tone.g, tone.b, mouse.containsMouse ? 0.16 : 0.10)
         : highlighted ? Qt.rgba(tone.r, tone.g, tone.b, 0.05) : "transparent"
    border.color: highlighted ? tone : theme.panelBorder
    border.width: 1

    MouseArea {
        id: mouse
        anchors.fill: parent
        hoverEnabled: true
        enabled: card.available
        cursorShape: card.available ? Qt.PointingHandCursor : Qt.ArrowCursor
        onClicked: card.activated()
    }

    RowLayout {
        id: content
        anchors.left: parent.left
        anchors.right: parent.right
        anchors.verticalCenter: parent.verticalCenter
        anchors.margins: 10
        spacing: 10

        // The key, as a keycap: filled when pressing it does something.
        Rectangle {
            Layout.alignment: Qt.AlignTop
            implicitWidth: 26
            implicitHeight: 26
            radius: Math.min(4, theme.radius)
            color: card.available ? card.tone : "transparent"
            border.color: card.available ? card.tone : theme.panelBorder
            border.width: 1
            Label {
                anchors.centerIn: parent
                text: card.key
                color: card.available ? "black" : theme.muted
                font.pixelSize: 13
                font.weight: Font.DemiBold
            }
        }
        ColumnLayout {
            Layout.fillWidth: true
            spacing: 2
            Label {
                Layout.fillWidth: true
                text: card.title
                color: card.highlighted ? theme.text : theme.muted
                font.pixelSize: 13
                font.weight: Font.DemiBold
                wrapMode: Text.Wrap
            }
            Label {
                Layout.fillWidth: true
                text: card.detail
                color: card.highlighted ? theme.text : theme.muted
                font.pixelSize: 12
                wrapMode: Text.Wrap
            }
            Label {
                Layout.fillWidth: true
                visible: card.command !== ""
                text: "$ " + card.command
                color: theme.muted
                font.pixelSize: 12
                font.family: "monospace"
                wrapMode: Text.WrapAnywhere
            }
        }
    }
}
