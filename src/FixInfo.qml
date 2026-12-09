import QtQuick

// What can be done about one package, worked out once for the list row, the
// action panel and the keys: an update in the repos (U), Claude's workaround
// (M), a fix that exists upstream but hasn't reached the repos, or nothing.
// Each state has a mark as well as a colour, so it reads without colour too.
QtObject {
    property var entry: ({})

    readonly property string layer: entry.layer || ""
    readonly property string updateTo: entry.updateTo || ""
    readonly property string fixAll: entry.fixAll || ""
    readonly property string mitigation: entry.mitigation || ""          // the step, in words
    readonly property string mitigationCommand: entry.mitigationCommand || ""
    readonly property bool canUpdate: updateTo !== "" && (layer === "system" || layer === "firmware")
    readonly property bool hasWorkaround: mitigation !== ""
    readonly property bool canMitigate: hasWorkaround && mitigationCommand !== ""   // M can run it

    readonly property string state: canUpdate ? "update"
                                   : hasWorkaround ? "workaround"
                                   : layer === "project" ? "project"
                                   : layer === "docker" ? "docker"
                                   : fixAll !== "" ? "upstream"
                                   : "none"
    readonly property string mark: ({update: "●", workaround: "◆", project: "▲", docker: "▲", upstream: "◐", none: "○"})[state]
    readonly property color color: state === "update" ? theme.good
                                 : state === "workaround" ? theme.accent
                                 : state === "upstream" ? theme.warn
                                 : theme.muted

    // The few words the list row shows after the version.
    readonly property string brief: {
        translator.language
        switch (state) {
        case "update": return qsTr("update ready: %1").arg(updateTo)
        case "workaround": return canMitigate ? qsTr("workaround ready") : qsTr("workaround to do by hand")
        case "project": return qsTr("fix it in the project")
        case "docker": return qsTr("rebuild the image")
        case "upstream": return qsTr("fixed upstream in %1, not in the repos yet").arg(fixAll)
        default: return qsTr("no fix yet")
        }
    }

    // Why U has nothing to run, for the action panel and the key.
    readonly property string updateReason: {
        translator.language
        if (canUpdate) return ""
        if (layer === "project") return qsTr("Ward can't update a project: update each dependency below to the version its CVE names.")
        if (layer === "docker") return qsTr("Ward can't update an image: rebuild it, or pull a newer one.")
        if (fixAll !== "") return qsTr("Not in the repos yet. Fixed upstream in %1; once the repos have it, the nightly download fetches it and Ward alerts you.").arg(fixAll)
        return qsTr("No fixed version has been published yet, upstream or in the repos.")
    }
    readonly property string mitigationReason: {
        translator.language
        return canMitigate ? ""
             : hasWorkaround ? qsTr("Claude's workaround is a step to do by hand, not one command; it's shown above.")
             : qsTr("Claude hasn't suggested a workaround for this package.")
    }
}
