import dash
from dash import dcc, html, dash_table
from dash.dependencies import Input, Output
import plotly.express as px
import plotly.graph_objects as go
from sniffer import NetSniffer
import pandas as pd

sniffer = NetSniffer()
sniffer.start()

app = dash.Dash(__name__, title="NetSentinel SOC")

app.layout = html.Div(style={'backgroundColor': '#050505', 'color': '#00ff41', 'fontFamily': 'monospace', 'padding': '30px'}, children=[
    html.Div(style={'display': 'flex', 'justifyContent': 'space-between', 'alignItems': 'center', 'borderBottom': '1px solid #00ff41', 'paddingBottom': '10px'}, children=[
        html.H1("NETSENTINEL // STRATEGIC SECURITY MONITOR", style={'margin': '0', 'letterSpacing': '2px'}),
        html.Div(style={'textAlign': 'right'}, children=[
            html.P("STATUS: [ ACTIVE ]", style={'margin': '0', 'color': '#00ff41'}),
            html.P("LOCATION: LAGOS_NODE_01", style={'margin': '0', 'fontSize': '10px', 'opacity': '0.7'})
        ])
    ]),
    
    # KPI Row
    html.Div(style={'display': 'flex', 'gap': '20px', 'marginTop': '20px'}, children=[
        html.Div(style={'flex': '1', 'backgroundColor': '#111', 'padding': '20px', 'borderRadius': '10px', 'border': '1px solid #333'}, children=[
            html.P("TOTAL PACKETS", style={'fontSize': '10px', 'color': '#aaa', 'margin': '0'}),
            html.H2(id='total-packets', children="0")
        ]),
        html.Div(style={'flex': '1', 'backgroundColor': '#111', 'padding': '20px', 'borderRadius': '10px', 'border': '1px solid #333'}, children=[
            html.P("ACTIVE THREATS", style={'fontSize': '10px', 'color': '#aaa', 'margin': '0'}),
            html.H2(id='active-threats', children="0", style={'color': '#ff4b2b'})
        ]),
        html.Div(style={'flex': '2', 'backgroundColor': '#111', 'padding': '20px', 'borderRadius': '10px', 'border': '1px solid #333'}, children=[
            html.P("TOP TALKER (SRC IP)", style={'fontSize': '10px', 'color': '#aaa', 'margin': '0'}),
            html.H2(id='top-ip', children="N/A", style={'fontSize': '20px'})
        ])
    ]),

    # Graphs Row
    html.Div(style={'display': 'flex', 'gap': '20px', 'marginTop': '20px'}, children=[
        html.Div(style={'flex': '1', 'backgroundColor': '#111', 'padding': '20px', 'borderRadius': '10px'}, children=[
            html.H4("PROTCOL DISTRIBUTION", style={'marginTop': '0', 'fontSize': '12px'}),
            dcc.Graph(id='proto-graph', config={'displayModeBar': False}, style={'height': '300px'})
        ]),
        html.Div(style={'flex': '2', 'backgroundColor': '#111', 'padding': '20px', 'borderRadius': '10px'}, children=[
            html.H4("TRAFFIC VOLUME (PPS)", style={'marginTop': '0', 'fontSize': '12px'}),
            dcc.Graph(id='timeline-graph', config={'displayModeBar': False}, style={'height': '300px'})
        ])
    ]),

    # Logs & Alerts Row
    html.Div(style={'display': 'flex', 'gap': '20px', 'marginTop': '20px'}, children=[
        html.Div(style={'flex': '2', 'backgroundColor': '#111', 'padding': '20px', 'borderRadius': '10px'}, children=[
            html.H4("LIVE TRAFFIC FEED", style={'marginTop': '0', 'fontSize': '12px'}),
            dash_table.DataTable(
                id='traffic-table',
                columns=[{"name": i.upper(), "id": i} for i in ["time", "src", "proto", "size"]],
                style_header={'backgroundColor': '#1a1a1a', 'fontWeight': 'bold', 'color': '#fff', 'border': 'none'},
                style_cell={'backgroundColor': '#111', 'color': '#00ff41', 'border': 'none', 'fontSize': '11px', 'textAlign': 'left'},
                page_size=8
            )
        ]),
        html.Div(style={'flex': '1', 'backgroundColor': '#111', 'padding': '20px', 'borderRadius': '10px', 'border': '1px solid #ff4b2b/30'}, children=[
            html.H4("INCIDENT LOGS", style={'marginTop': '0', 'fontSize': '12px', 'color': '#ff4b2b'}),
            html.Div(id='incident-feed', style={'height': '220px', 'overflowY': 'scroll', 'fontSize': '11px'})
        ])
    ]),
    
    dcc.Interval(id='refresh-timer', interval=3000, n_intervals=0)
])

@app.callback(
    [Output('total-packets', 'children'),
     Output('active-threats', 'children'),
     Output('top-ip', 'children'),
     Output('proto-graph', 'figure'),
     Output('timeline-graph', 'figure'),
     Output('traffic-table', 'data'),
     Output('incident-feed', 'children')],
    [Input('refresh-timer', 'n_intervals')]
)
def update_soc(n):
    df = sniffer.get_data()
    stats, alerts = sniffer.get_stats()
    
    # Proto Chart
    proto_fig = px.pie(
        names=list(stats["protocols"].keys()),
        values=list(stats["protocols"].values()),
        hole=.6,
        color_discrete_sequence=px.colors.sequential.Greens_r
    )
    proto_fig.update_layout(showlegend=False, paper_bgcolor='rgba(0,0,0,0)', plot_bgcolor='rgba(0,0,0,0)', margin=dict(t=0, b=0, l=0, r=0))
    
    # Timeline Chart
    times = list(stats["timeline"].keys())[-20:]
    counts = [stats["timeline"][t] for t in times]
    line_fig = go.Figure(data=go.Scatter(x=times, y=counts, mode='lines+markers', line=dict(color='#00ff41', width=3)))
    line_fig.update_layout(paper_bgcolor='rgba(0,0,0,0)', plot_bgcolor='rgba(0,0,0,0)', margin=dict(t=10, b=10, l=10, r=10),
                          xaxis=dict(showgrid=False, color='#555'), yaxis=dict(showgrid=True, gridcolor='#222', color='#555'))
    
    # Alerts Mapping
    alert_elements = [
        html.Div(style={'borderLeft': f'3px solid {"#ff4b2b" if a["severity"] == "CRITICAL" else "#ffa500"}', 'paddingLeft': '10px', 'marginBottom': '10px'}, children=[
            html.P(f"[{a['timestamp']}] {a['severity']}", style={'margin': '0', 'fontWeight': 'bold', 'color': "#ff4b2b" if a["severity"] == "CRITICAL" else "#ffa500"}),
            html.P(a['message'], style={'margin': '0', 'opacity': '0.8'})
        ]) for a in alerts
    ]
    
    top_talker = stats["top_ips"].most_common(1)
    top_ip_display = top_talker[0][0] if top_talker else "N/A"
    
    return str(stats["total_packets"]), str(len(alerts)), top_ip_display, proto_fig, line_fig, df.tail(10).to_dict('records'), alert_elements

if __name__ == '__main__':
    app.run_server(port=8050, debug=False)
