import pymsteams

def send_teams_alert(webhook_url, title, message):
    myTeamsMessage = pymsteams.connectorcard(webhook_url)
    myTeamsMessage.title(title)
    myTeamsMessage.text(message)
    myTeamsMessage.send()
