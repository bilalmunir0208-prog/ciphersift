import React from 'react';
import {
  Area,
  AreaChart,
  CartesianGrid,
  Cell,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';

export interface ThreatSlice {
  name: string;
  value: number;
  color: string;
}

export interface ActivityPoint {
  day: string;
  scans: number;
  threats: number;
  safe: number;
}

export function ThreatDistributionChart({ data }: { data: ThreatSlice[] }) {
  const nonZero = data.filter((d) => d.value > 0);
  const displayData =
    nonZero.length > 0 ? nonZero : [{ name: 'No Data', value: 1, color: '#1b2634' }];

  return (
    <div className="h-60 w-full flex flex-col sm:flex-row items-center gap-4">
      <div className="w-full sm:w-1/2 h-52">
        <ResponsiveContainer width="100%" height="100%">
          <PieChart>
            <Pie
              data={displayData}
              dataKey="value"
              nameKey="name"
              cx="50%"
              cy="50%"
              innerRadius={52}
              outerRadius={80}
              paddingAngle={3}
              stroke="none"
            >
              {displayData.map((entry) => (
                <Cell key={entry.name} fill={entry.color} />
              ))}
            </Pie>
            <Tooltip
              contentStyle={{
                backgroundColor: '#090e15',
                borderColor: '#1b2634',
                borderRadius: '10px',
                fontSize: '12px',
                color: '#FFFFFF',
              }}
            />
          </PieChart>
        </ResponsiveContainer>
      </div>
      <div className="w-full sm:w-1/2 space-y-2.5">
        {data.map((item) => (
          <div key={item.name} className="flex items-center justify-between text-xs">
            <span className="flex items-center gap-2 text-vyra-muted">
              <span
                className="h-2.5 w-2.5 rounded-full shrink-0"
                style={{ backgroundColor: item.color }}
              />
              {item.name}
            </span>
            <span className="font-mono font-semibold text-vyra-text">{item.value}</span>
          </div>
        ))}
      </div>
    </div>
  );
}

export function ActivityTimelineChart({ data }: { data: ActivityPoint[] }) {
  return (
    <div className="h-60 w-full">
      <ResponsiveContainer width="100%" height="100%">
        <AreaChart data={data} margin={{ top: 8, right: 12, left: -20, bottom: 0 }}>
          <defs>
            <linearGradient id="vyraScansGrad" x1="0" y1="0" x2="0" y2="1">
              <stop offset="5%" stopColor="#2dd4bf" stopOpacity={0.32} />
              <stop offset="95%" stopColor="#2dd4bf" stopOpacity={0} />
            </linearGradient>
            <linearGradient id="vyraThreatsGrad" x1="0" y1="0" x2="0" y2="1">
              <stop offset="5%" stopColor="#EF4444" stopOpacity={0.38} />
              <stop offset="95%" stopColor="#EF4444" stopOpacity={0} />
            </linearGradient>
          </defs>
          <CartesianGrid strokeDasharray="3 3" stroke="#1b2634" vertical={false} />
          <XAxis
            dataKey="day"
            stroke="#94a3b8"
            tick={{ fill: '#94a3b8', fontSize: 11 }}
            axisLine={false}
            tickLine={false}
          />
          <YAxis
            stroke="#94a3b8"
            tick={{ fill: '#94a3b8', fontSize: 11 }}
            axisLine={false}
            tickLine={false}
          />
          <Tooltip
            contentStyle={{
              backgroundColor: '#090e15',
              borderColor: '#1b2634',
              borderRadius: '10px',
              fontSize: '12px',
              color: '#FFFFFF',
            }}
          />
          <Area
            type="monotone"
            dataKey="scans"
            name="Total Analyses"
            stroke="#2dd4bf"
            strokeWidth={2}
            fill="url(#vyraScansGrad)"
          />
          <Area
            type="monotone"
            dataKey="threats"
            name="Flagged Risks"
            stroke="#EF4444"
            strokeWidth={2}
            fill="url(#vyraThreatsGrad)"
          />
        </AreaChart>
      </ResponsiveContainer>
    </div>
  );
}
