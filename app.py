import dash
from dash import dcc, html, dash_table
from dash.dependencies import Input, Output
import plotly.express as px
from sniffer import NetSniffer
import pandas as pd

# Initialize sniffer
sniffer = NetSniffer()
sniffer.start()

app = dash.Dash(__name__)

app.layout = html.Div(style={'backgroundColor': '#0a0a0a', 'color': '#00ff41', 'fontFamily': 'monospace', 'padding': '20px'}, children=[
    html.H1("NETSENTINEL: REAL-TIME THREAT MONITOR", style={'textAlign': 'center', 'borderBottom': '2px solid #00ff41'}),
    
    html.Div(className='row', style={'display': 'flex', 'gap': '20px', 'marginTop': '20px'}, children=[
        html.Div(className='six columns', style={'flex': '1'}, children=[
            html.H3("Protocol Distribution"),
            dcc.Graph(id='protocol-chart')
        ]),
        html.Div(className='six columns', style={'flex': '1'}, children=[
            html.H3("Live Traffic Log"),
            dash_table.DataTable(
                id='live-table',
                columns=[{"name": i, "id": i} for i in ["time", "src", "dst", "proto", "size"]],
                style_header={'backgroundColor': '#1a1a1a', 'fontWeight': 'bold'},
                style_cell={'backgroundColor': '#000', 'color': '#00ff41', 'border': '1px solid #333', 'fontSize': '10px'},
                page_size=10
            )
        ])
    ]),
    
    html.Div(style={'marginTop': '40px'}, children=[
        html.H3("Security Alerts"),
        html.Div(id='alerts-feed', style={'height': '150px', 'overflowY': 'scroll', 'border': '1px solid #ff0000', 'padding': '10px'})
    ]),
    
    dcc.Interval(id='interval-component', interval=2*1000, n_intervals=0)
])

@app.callback(
    [Output('protocol-chart', 'figure'),
     Output('live-table', 'data'),
     Output('alerts-feed', 'children')],
    [Input('interval-component', 'n_intervals')]
)
def update_dashboard(n):
    df = sniffer.get_data()
    stats = sniffer.get_stats()
    
    # Protocol Chart
    fig = px.pie(
        names=list(stats["protocols"].keys()), 
        values=list(stats["protocols"].values()),
        hole=.4,
        template='plotly_dark'
    )
    fig.update_layout(paper_bgcolor='rgba(0,0,0,0)', plot_bgcolor='rgba(0,0,0,0)')
    
    # Live Table
    table_data = df.tail(10).to_dict('records')
    
    # Simple Anomaly Logic
    alerts = []
    top_ip = stats["top_ips"].most_common(1)
    if top_ip and top_ip[0][1] > 100:
        alerts.append(html.P(f"🚨 ALERT: High Traffic Surge from {top_ip[0][0]} detected!", style={'color': '#ff0000'}))
    
    if not alerts:
        alerts.append(html.P("✅ Monitoring... No immediate threats detected."))
        
    return fig, table_data, alerts

if __name__ == '__main__':
    print("[*] NetSentinel Dashboard initializing on http://127.0.0.1:8050")
    app.run_server(debug=False, port=8050)
